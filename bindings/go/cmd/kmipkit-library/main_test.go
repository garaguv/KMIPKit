package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name, content, link string
	kind                byte
}

func archive(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	zipped := gzip.NewWriter(&buffer)
	out := tar.NewWriter(zipped)
	for _, each := range entries {
		header := &tar.Header{Name: each.name, Typeflag: each.kind, Mode: 0o644, Linkname: each.link, Size: int64(len(each.content))}
		if each.kind != tar.TypeReg {
			header.Size = 0
		}
		if err := out.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if each.kind == tar.TypeReg {
			if _, err := out.Write([]byte(each.content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// serve answers as a release would: the archive, and SHA256SUMS with sum.
func serve(t *testing.T, data []byte, sum string) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/c-v1.1.0/SHA256SUMS", "/v1.5.0/SHA256SUMS-c-1.1.0":
			fmt.Fprintf(w, "%s  kmipkit_c-1.1.0-linux-x86_64.tar.gz\n", sum)
		case "/c-v1.1.0/kmipkit_c-1.1.0-linux-x86_64.tar.gz", "/v1.5.0/kmipkit_c-1.1.0-linux-x86_64.tar.gz":
			w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func sha(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

var good = []entry{
	{name: "kmipkit_c-1.1.0-linux-x86_64/", kind: tar.TypeDir},
	{name: "kmipkit_c-1.1.0-linux-x86_64/lib/libkmipkit_c.so.1", content: "ELF", kind: tar.TypeReg},
	{name: "kmipkit_c-1.1.0-linux-x86_64/lib/libkmipkit_c.so", link: "libkmipkit_c.so.1", kind: tar.TypeSymlink},
	{name: "kmipkit_c-1.1.0-linux-x86_64/lib/pkgconfig/kmipkit.pc", content: "Name: kmipkit", kind: tar.TypeReg},
}

var lib = library{"kmipkit_c", "c", "1.1.0", "c-v1.1.0"}

func TestAReleaseIsCheckedAndUnpacked(t *testing.T) {
	data := archive(t, good)
	server := serve(t, data, sha(data))
	dir := t.TempDir()
	where, err := fetch(server.Client(), server.URL, dir, lib, "linux-x86_64")
	if err != nil {
		t.Fatal(err)
	}
	if text, err := os.ReadFile(filepath.Join(where, "lib", "libkmipkit_c.so")); err != nil || string(text) != "ELF" {
		t.Fatalf("the link: %q %v", text, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("left beside it: %v", entries)
	}
	// A second time it is not fetched again.
	server.Close()
	if again, err := fetch(server.Client(), server.URL, dir, lib, "linux-x86_64"); err != nil || again != where {
		t.Fatal(again, err)
	}
	env := environment("linux-x86_64", []string{where})
	if !strings.Contains(env, "export PKG_CONFIG_PATH='"+filepath.Join(where, "lib", "pkgconfig")+"'") ||
		!strings.Contains(env, "-Wl,-rpath,"+filepath.Join(where, "lib")) {
		t.Fatal(env)
	}
	// A folder with a space is one flag for cgo, not two.
	if env := environment("linux-x86_64", []string{"/home/a b/c"}); !strings.Contains(env, `"-Wl,-rpath,`+filepath.Join("/home/a b/c", "lib")+`"`) {
		t.Fatal(env)
	}
	if env := environment("windows-x86_64", []string{"C:/Users/a b/kmipkit_c-1"}); !strings.Contains(env, `"-IC:/Users/a b/kmipkit_c-1/include"`) {
		t.Fatal(env)
	}
}

// A release of KMIPKit has the files of every package, and the checksums of
// each apart.
func TestTheReleaseThatHasAVersion(t *testing.T) {
	for _, each := range []struct{ pack, version, release, tag string }{
		{"c", cVersion, "", cTag},
		{"c-agility", agilityVersion, "", agilityTag},
		{"c", "1.2.0", "", "c-v1.2.0"},
		{"c-agility", "1.1.0", "", "c-agility-v1.1.0"},
		{"c", "1.10.0", "", "v1.10.0"},
		{"c-agility", "1.9.1", "1.10.0", "v1.10.0"},
	} {
		if tag := tagOf(each.pack, each.version, each.release); tag != each.tag {
			t.Errorf("%v: %s", each, tag)
		}
	}
	data := archive(t, good)
	server := serve(t, data, sha(data))
	in := library{"kmipkit_c", "c", "1.1.0", tagOf("c", "1.1.0", "1.5.0")}
	if _, err := fetch(server.Client(), server.URL, t.TempDir(), in, "linux-x86_64"); err != nil {
		t.Fatal(err)
	}
	in.tag = tagOf("c", "1.1.0", "../x")
	if _, err := fetch(server.Client(), server.URL, t.TempDir(), in, "linux-x86_64"); err == nil {
		t.Fatal("a release that is not one")
	}
}

func TestRefused(t *testing.T) {
	for _, each := range []struct {
		why     string
		entries []entry
		sum     func([]byte) string
		error   string
	}{
		{"another checksum", good, func([]byte) string { return strings.Repeat("0", 64) }, "SHA256SUMS says"},
		{"no checksum", good, func([]byte) string { return "nothing" }, "no SHA-256"},
		{"a path out", []entry{{name: "kmipkit_c-1.1.0-linux-x86_64/../../evil", content: "x", kind: tar.TypeReg}}, sha, "outside"},
		{"an absolute path", []entry{{name: "/tmp/evil", content: "x", kind: tar.TypeReg}}, sha, "outside"},
		{"a link out", []entry{{name: "kmipkit_c-1.1.0-linux-x86_64/lib", link: "../../..", kind: tar.TypeSymlink}}, sha, "not to a file beside it"},
		{"a link above", []entry{{name: "kmipkit_c-1.1.0-linux-x86_64/lib", link: "..", kind: tar.TypeSymlink}}, sha, "not to a file beside it"},
		{"a link below", []entry{{name: "kmipkit_c-1.1.0-linux-x86_64/x", link: "lib/x", kind: tar.TypeSymlink}}, sha, "not to a file beside it"},
		{"an absolute link", []entry{{name: "kmipkit_c-1.1.0-linux-x86_64/x", link: "/etc/passwd", kind: tar.TypeSymlink}}, sha, "not to a file beside it"},
		{"a hard link", []entry{{name: "kmipkit_c-1.1.0-linux-x86_64/x", link: "/etc/passwd", kind: tar.TypeLink}}, sha, "refused"},
		{"a file twice", append(append([]entry{}, good...), good[1]), sha, "exists"},
	} {
		t.Run(each.why, func(t *testing.T) {
			data := archive(t, each.entries)
			server := serve(t, data, each.sum(data))
			dir := t.TempDir()
			_, err := fetch(server.Client(), server.URL, dir, lib, "linux-x86_64")
			if err == nil || !strings.Contains(err.Error(), each.error) {
				t.Fatalf("%v, not %q", err, each.error)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Fatalf("left: %v", entries)
			}
		})
	}
}

func TestOtherReleasesAndPlatforms(t *testing.T) {
	server := serve(t, nil, "")
	if _, err := fetch(server.Client(), server.URL, t.TempDir(), library{"kmipkit_c", "c", "9.9.9", "v9.9.9"}, "linux-x86_64"); err == nil ||
		!strings.Contains(err.Error(), "404") {
		t.Fatal(err)
	}
	if _, err := fetch(server.Client(), server.URL, t.TempDir(), library{"kmipkit_c", "c", "1.1.0/../x", "c-v1.1.0"}, "linux-x86_64"); err == nil {
		t.Fatal("a version that is not one")
	}
	if _, err := platformOf("freebsd", "amd64"); err == nil {
		t.Fatal("freebsd")
	}
	if p, _ := platformOf("darwin", "arm64"); p != "macos-arm64" {
		t.Fatal(p)
	}
	env := environment("windows-x86_64", []string{"C:/c/kmipkit_c-1.1.0-windows-x86_64", "C:/c/kmipkit_agility_c-1.1.0-windows-x86_64"})
	if !strings.Contains(env, "kmipkit_agility_c-1.1.0-windows-x86_64/bin/kmipkit_agility_c.dll") ||
		!strings.Contains(env, "GOFLAGS=-tags=kmipkit_manual") || !strings.Contains(env, "'/c/c/kmipkit_c-1.1.0-windows-x86_64/bin:") {
		t.Fatal(env)
	}
}
