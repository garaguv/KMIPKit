// The command kmipkit-library fetches the C library the package kmipkit
// needs, kmipkit_c, for this platform: the archive of its GitHub release,
// checked against the release's SHA256SUMS, unpacked in a directory of the
// user's cache. It prints what to set for go build and go run:
//
//	eval "$(go run github.com/garaguv/KMIPKit/bindings/go/cmd/kmipkit-library@v1.3.0)"
//	go run .
//
// -agility fetches the library of crypto-agility too, -dir unpacks
// elsewhere, -version and -agility-version take other versions of the same
// ABI, and -release says which release of KMIPKit has them. It needs neither cgo nor the C library (docs/go/install.md).
package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// The C libraries this module was released with, of the ABI it needs
// (`cargo xtask check` keeps them equal to the libraries').
const (
	cVersion       = "1.3.0"
	agilityVersion = "1.2.0"
)

// The tags of the releases that have them.
const (
	cTag       = "c-v1.3.0"
	agilityTag = "c-agility-v1.2.0"
)

// Where the releases are. Only HTTPS.
const releases = "https://github.com/garaguv/KMIPKit/releases/download"

// The largest archive or SHA256SUMS it reads: far above any release's.
const limit = 256 << 20

func main() {
	agility := flag.Bool("agility", false, "fetch kmipkit_agility_c too, for the module of crypto-agility")
	version := flag.String("version", cVersion, "the version of kmipkit_c")
	agilityRelease := flag.String("agility-version", agilityVersion, "the version of kmipkit_agility_c")
	release := flag.String("release", "", "the release of KMIPKit (X.Y.Z) that has those versions, if its number is not theirs")
	dir := flag.String("dir", "", "where to unpack (default: kmipkit under the user's cache directory)")
	flag.Parse()
	if flag.NArg() != 0 {
		fail(fmt.Errorf("unexpected arguments: %s", strings.Join(flag.Args(), " ")))
	}
	platform, err := platformOf(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		fail(err)
	}
	if *dir == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			fail(fmt.Errorf("no cache directory (%v): name one with -dir", err))
		}
		*dir = filepath.Join(cache, "kmipkit")
	}
	client := &http.Client{Timeout: 10 * time.Minute}
	libraries := []library{{"kmipkit_c", "c", *version, tagOf("c", *version, *release)}}
	if *agility {
		libraries = append(libraries, library{"kmipkit_agility_c", "c-agility", *agilityRelease,
			tagOf("c-agility", *agilityRelease, *release)})
	}
	var unpacked []string
	for _, each := range libraries {
		where, err := fetch(client, releases, *dir, each, platform)
		if err != nil {
			fail(err)
		}
		unpacked = append(unpacked, where)
	}
	fmt.Print(environment(platform, unpacked))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "kmipkit-library:", err)
	os.Exit(1)
}

// A library: its name, its package, its version and the tag of the release
// that has it.
type library struct{ name, pack, version, tag string }

// tagOf is the tag of the release that has a version of a package: the one
// asked for; that of this module's own version; up to 1.3.0 of kmipkit_c and
// 1.2.0 of kmipkit_agility_c, a release of the package alone; and else the
// release of KMIPKit of that number.
func tagOf(pack, version, release string) string {
	own, tag, alone := cVersion, cTag, [3]int{1, 3, 0}
	if pack == "c-agility" {
		own, tag, alone = agilityVersion, agilityTag, [3]int{1, 2, 0}
	}
	var number [3]int
	// What is not a version is refused by fetch.
	fmt.Sscanf(version, "%d.%d.%d", &number[0], &number[1], &number[2])
	switch {
	case release != "":
		return "v" + release
	case version == own:
		return tag
	case slices.Compare(number[:], alone[:]) <= 0:
		return pack + "-v" + version
	}
	return "v" + version
}

// sums is the name of the checksums of the library in its release.
func (lib library) sums() string {
	if strings.HasPrefix(lib.tag, "v") {
		return "SHA256SUMS-" + lib.pack + "-" + lib.version
	}
	return "SHA256SUMS"
}

// platformOf names the platform as the releases do.
func platformOf(goos, goarch string) (string, error) {
	switch goos + "/" + goarch {
	case "linux/amd64":
		return "linux-x86_64", nil
	case "linux/arm64":
		return "linux-aarch64", nil
	case "darwin/arm64":
		return "macos-arm64", nil
	case "darwin/amd64":
		return "macos-x86_64", nil
	case "windows/amd64":
		return "windows-x86_64", nil
	}
	return "", fmt.Errorf("no release of the C library for %s/%s: build it from source (docs/c/building.md)", goos, goarch)
}

// fetch downloads the archive of lib for platform from base, checks it
// against the release's SHA256SUMS and unpacks it in dir; it returns the
// directory the library is in. One unpacked before is kept as it is.
func fetch(client *http.Client, base, dir string, lib library, platform string) (string, error) {
	if !validVersion(lib.version) {
		return "", fmt.Errorf("%q is not a version (X.Y.Z)", lib.version)
	}
	if number, all := strings.CutPrefix(lib.tag, "v"); all && !validVersion(number) {
		return "", fmt.Errorf("%q is not a release (X.Y.Z)", number)
	}
	name := fmt.Sprintf("%s-%s-%s", lib.name, lib.version, platform)
	target := filepath.Join(dir, name)
	if _, err := os.Stat(target); err == nil {
		fmt.Fprintf(os.Stderr, "kmipkit-library: %s is already in %s\n", name, dir)
		return target, nil
	}
	archive := name + ".tar.gz"
	if strings.HasPrefix(platform, "windows-") {
		archive = name + ".zip"
	}
	release := base + "/" + lib.tag + "/"
	sums, err := get(client, release+lib.sums())
	if err != nil {
		return "", err
	}
	want, err := sumOf(sums, archive)
	if err != nil {
		return "", fmt.Errorf("%s%s: %w", release, lib.sums(), err)
	}
	data, err := get(client, release+archive)
	if err != nil {
		return "", err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != want {
		return "", fmt.Errorf("%s%s: its SHA-256 is %x, and SHA256SUMS says %s: not unpacked", release, archive, got, want)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	// Unpacked aside and renamed when whole: a failure leaves nothing.
	temporary, err := os.MkdirTemp(dir, ".unpacking-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(temporary)
	if strings.HasSuffix(archive, ".zip") {
		err = unzip(data, temporary)
	} else {
		err = untar(data, temporary)
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", archive, err)
	}
	if err := os.Rename(filepath.Join(temporary, name), target); err != nil {
		return "", fmt.Errorf("%s: no directory %s in it (%w)", archive, name, err)
	}
	fmt.Fprintf(os.Stderr, "kmipkit-library: %s, checked against %s of %s, unpacked in %s\n",
		archive, lib.sums(), lib.tag, dir)
	return target, nil
}

func validVersion(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return false
		}
	}
	return true
}

// get reads url whole, up to limit.
func get(client *http.Client, url string) ([]byte, error) {
	answer, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s (is there such a release? -version names another version, and -release the release that has it)", url, answer.Status)
	}
	data, err := io.ReadAll(io.LimitReader(answer.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", url, limit)
	}
	return data, nil
}

// sumOf finds the SHA-256 of file in the text of a SHA256SUMS.
func sumOf(sums []byte, file string) (string, error) {
	lines := bufio.NewScanner(bytes.NewReader(sums))
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == file {
			if sum, err := hex.DecodeString(fields[0]); err == nil && len(sum) == sha256.Size {
				return strings.ToLower(fields[0]), nil
			}
		}
	}
	return "", fmt.Errorf("no SHA-256 of %s", file)
}

// inside is the path of name under root, or an error if name would leave it.
func inside(root, name string) (string, error) {
	clean := path.Clean(strings.ReplaceAll(name, `\`, "/"))
	if clean == "." || path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") ||
		strings.Contains(clean, ":") {
		return "", fmt.Errorf("the entry %q is outside the archive's directory: refused", name)
	}
	return filepath.Join(root, filepath.FromSlash(clean)), nil
}

func untar(data []byte, root string) error {
	unzipped, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	entries := tar.NewReader(unzipped)
	for {
		header, err := entries.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		where, err := inside(root, header.Name)
		if err != nil {
			return err
		}
		switch header.Typeflag {
		case tar.TypeDir:
			err = os.MkdirAll(where, 0o755)
		case tar.TypeReg:
			err = write(where, entries, header.FileInfo().Mode().Perm()&0o755)
		case tar.TypeSymlink:
			// Only a link to a file beside it or below (libkmipkit_c.so to
			// libkmipkit_c.so.1): never out of the directory.
			target := header.Linkname
			if _, err := inside(root, path.Join(path.Dir(header.Name), target)); err != nil || path.IsAbs(target) ||
				strings.Contains(target, "..") {
				return fmt.Errorf("the link %q points to %q, outside its directory: refused", header.Name, target)
			}
			if err = os.MkdirAll(filepath.Dir(where), 0o755); err == nil {
				err = os.Symlink(target, where)
			}
		default:
			return fmt.Errorf("the entry %q is of a kind an archive of the library does not have: refused", header.Name)
		}
		if err != nil {
			return err
		}
	}
}

func unzip(data []byte, root string) error {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	for _, entry := range archive.File {
		where, err := inside(root, entry.Name)
		if err != nil {
			return err
		}
		mode := entry.Mode()
		switch {
		case mode.IsDir():
			err = os.MkdirAll(where, 0o755)
		case mode.IsRegular():
			var content io.ReadCloser
			if content, err = entry.Open(); err == nil {
				err = write(where, content, 0o644)
				content.Close()
			}
		default:
			return fmt.Errorf("the entry %q is of a kind an archive of the library does not have: refused", entry.Name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// write makes the file where, which must not exist (nor be a link).
func write(where string, content io.Reader, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(where), 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(where, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(file, io.LimitReader(content, limit)); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// environment is what to set, as a POSIX shell's commands, for the
// libraries unpacked in dirs (the core's first).
func environment(platform string, dirs []string) string {
	quote := func(text string) string { return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'" }
	// One flag of cgo, which splits its variables at spaces outside quotes.
	flag := func(text string) string {
		if strings.ContainsAny(text, " \t") {
			return `"` + text + `"`
		}
		return text
	}
	var out strings.Builder
	if strings.HasPrefix(platform, "windows-") {
		// No pkg-config on Windows: the tag kmipkit_manual, and the DLLs named whole.
		var cflags, ldflags, bins []string
		for _, dir := range dirs {
			dir = filepath.ToSlash(dir)
			cflags = append(cflags, flag("-I"+dir+"/include"))
			ldflags = append(ldflags, flag(dir+"/bin/"+libraryName(dir)+".dll"))
			// PATH of Git Bash, whose separator is ':': /c/... rather than C:/...
			bin := dir + "/bin"
			if len(bin) > 1 && bin[1] == ':' {
				bin = "/" + strings.ToLower(bin[:1]) + bin[2:]
			}
			bins = append(bins, bin)
		}
		fmt.Fprintf(&out, "export GOFLAGS=-tags=kmipkit_manual\n")
		fmt.Fprintf(&out, "export CGO_CFLAGS=%s\n", quote(strings.Join(cflags, " ")))
		fmt.Fprintf(&out, "export CGO_LDFLAGS=%s\n", quote(strings.Join(ldflags, " ")))
		fmt.Fprintf(&out, "export PATH=%s\"${PATH:+:$PATH}\"\n", quote(strings.Join(bins, ":")))
		return out.String()
	}
	var pc, rpath []string
	for _, dir := range dirs {
		pc = append(pc, filepath.Join(dir, "lib", "pkgconfig"))
		rpath = append(rpath, flag("-Wl,-rpath,"+filepath.Join(dir, "lib")))
	}
	fmt.Fprintf(&out, "export PKG_CONFIG_PATH=%s\"${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}\"\n", quote(strings.Join(pc, ":")))
	// The program finds the library where it was unpacked, without LD_LIBRARY_PATH.
	fmt.Fprintf(&out, "export CGO_LDFLAGS=%s\"${CGO_LDFLAGS:+ $CGO_LDFLAGS}\"\n", quote(strings.Join(rpath, " ")))
	return out.String()
}

// libraryName is the library's name in the directory dir of an archive
// (kmipkit_c-1.3.0-windows-x86_64: kmipkit_c).
func libraryName(dir string) string {
	name := path.Base(dir)
	if i := strings.Index(name, "-"); i > 0 {
		return name[:i]
	}
	return name
}
