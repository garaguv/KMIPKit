package main

// Writes the results file: the claims next to what was measured, table by
// table, and the detail of every check that did not pass.
//
// The document has the structure and the words of the one
// verifications/runners/rust/src/report.rs writes, so that the reports can be
// compared line by line. Only the lines that say which program wrote it
// differ.

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// serverIdentity is what the server said about itself, for the header.
type serverIdentity struct {
	name, version, vendor, versions string
}

// run is a run, as the report tells it.
type run struct {
	records    []record
	configs    []config // the configurations the checks ran in
	server     serverIdentity
	leftBehind []string // objects the suite could not destroy
	settings   told     // of the constraints and the defaults of the server
	claims     *claims  // nil without --claims
	vendor     string   // the product --vendor named, or ""
	// profile is the one --profile gave: what the flexible way was; nil
	// without it.
	profile *kmipkit.Profile
	command string // the options that say what was verified
}

// versionsOf are the versions of the configurations, in their order, each once.
func versionsOf(configs []config) []kmipkit.Version {
	var found []kmipkit.Version
	for _, c := range configs {
		seen := false
		for _, v := range found {
			seen = seen || v == c.version
		}
		if !seen {
			found = append(found, c.version)
		}
	}
	return found
}

// flexibleWay is what the flexible way of the run was, for the summary.
func (r *run) flexibleWay() string {
	if r.profile != nil {
		settings := "none"
		if entries := r.profile.Entries(); len(entries) > 0 {
			texts := make([]string, len(entries))
			for i, entry := range entries {
				texts[i] = fmt.Sprintf("`%s: %s`", entry.Setting, settingText(entry.Value))
			}
			settings = strings.Join(texts, ", ")
		}
		return fmt.Sprintf("the settings of the profile of %s (%s)", r.profile, settings)
	}
	text := "`EnumerationNames::Hexadecimal` (enumeration values " +
		"written as numbers in JSON and XML, the other form the KMIP Profiles define), " +
		"`MaskNames::Number` (masks written as their numbers instead of the names of their bits, " +
		"the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as " +
		"KMIP defines them, which are kept apart)"
	if r.vendor != "" {
		text += fmt.Sprintf(", and the tags and values %s adds to KMIP declared and written by name", r.vendor)
	}
	return text
}

// settingText is the value of a setting of a profile as the profile files
// write it ("number" for MaskNamesNumber): the package gives the constant,
// not its name.
func settingText(value any) string {
	switch value {
	case kmipkit.TagNamesByName, kmipkit.EnumerationNamesByName, kmipkit.MaskNamesByName,
		kmipkit.ExtensionNamesByName:
		return "by_name"
	case kmipkit.TagNamesHexadecimal, kmipkit.EnumerationNamesHexadecimal, kmipkit.ExtensionNamesHexadecimal,
		kmipkit.JSONNumbersHexadecimal, kmipkit.JSONDateTimesHexadecimal:
		return "hexadecimal"
	case kmipkit.MaskNamesNumber, kmipkit.JSONNumbersNumber:
		return "number"
	case kmipkit.JSONDateTimesText:
		return "text"
	case kmipkit.StructureTypesOmitted, kmipkit.XMLNamespaceOmitted:
		return "omitted"
	case kmipkit.StructureTypesWritten, kmipkit.XMLNamespaceWritten:
		return "written"
	case kmipkit.TextReadingLenient:
		return "lenient"
	case kmipkit.TextReadingStrict:
		return "strict"
	case kmipkit.UnreadableAttributesFail:
		return "fail"
	case kmipkit.UnreadableAttributesKeep:
		return "keep"
	case kmipkit.NegotiationUnreadableIsRefusal:
		return "unreadable_is_refusal"
	case kmipkit.NegotiationOnlyRefusals:
		return "only_refusals"
	}
	return fmt.Sprint(value)
}

// mark is the mark of a table cell.
type mark int

const (
	markYes      mark = iota
	markFlexible      // every check passed, some of them only the flexible way
	markNo
	markPartial
	markNotApplicable
	markNothing // no check ran, or none could: the report says why
)

func (m mark) symbol() string {
	return [...]string{"✅", "🔧", "❌", "⚠️", "N/A", "·"}[m]
}

func (c claim) symbol() string {
	return [...]string{"✅", "❌", "N/A", "—", ""}[c]
}

// disagrees: what was measured is not what the documentation says.
// Something that works and is not documented counts: it is worth a marker.
func disagrees(c claim, m mark) bool {
	if m == markNothing || c == claimNotCovered {
		return false
	}
	switch c {
	case claimYes:
		return m != markYes
	case claimNo:
		return m != markNo
	case claimNotApplicable:
		return m != markNotApplicable
	}
	return !(m == markNo || m == markNotApplicable)
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isUUID(at string) bool {
	if len(at) < 36 {
		return false
	}
	for n := range 36 {
		hyphen := n == 8 || n == 13 || n == 18 || n == 23
		if hyphen && at[n] != '-' || !hyphen && !isHexDigit(at[n]) {
			return false
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return c < 0x80 && (unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)))
}

// stable replaces what changes from run to run (identifiers, the names of
// this run's objects) so that equal outcomes compare equal and the file is
// stable.
func stable(source string) string {
	const name = "kmipkit-interop-"
	var out strings.Builder
	for i := 0; i < len(source); {
		switch {
		case isUUID(source[i:]):
			out.WriteString("<id>")
			i += 36
			// Cosmian KMS names the public key of a pair after the private one.
			if strings.HasPrefix(source[i:], "_pk") {
				i += 3
			}
		case strings.HasPrefix(source[i:], name) && len(source) > i+len(name) &&
			source[i+len(name)] >= '0' && source[i+len(name)] <= '9':
			out.WriteString("<name>")
			i += len(name)
			for i < len(source) && (isAlnum(source[i]) || source[i] == '-') {
				i++
			}
		default:
			out.WriteByte(source[i])
			i++
		}
	}
	return out.String()
}

// cell is a text the server or the library wrote, as a table cell or a
// list line: on one line, and shown as written. Markdown would take <id>
// for an HTML tag and hide it, * for emphasis, &lt; for a character: each
// such character is escaped with a backslash.
func cell(source string) string {
	return cellEscapes.Replace(stable(source))
}

var cellEscapes = strings.NewReplacer("\r", " ", "\n", " ", "|", "\\|", "\\", "\\\\", "`", "\\`",
	"*", "\\*", "<", "\\<", ">", "\\>", "&", "\\&")

// markdownCell is Markdown the claims file wrote (its source has links):
// on one line, and only | escaped.
func markdownCell(source string) string {
	return strings.NewReplacer("|", "\\|", "\r", " ", "\n", " ").Replace(source)
}

// codeSpan is a text the server wrote, as a code span in a table cell: on
// one line, | escaped, and between fences of one backtick more than the
// longest run of backticks in it, with a space inside each when it starts
// or ends with a backtick or a space (CommonMark 6.1): no text ends the
// span early.
func codeSpan(source string) string {
	text := markdownCell(source)
	longest, run := 0, 0
	for i := 0; i < len(text); i++ {
		if text[i] == '`' {
			run++
		} else {
			run = 0
		}
		longest = max(longest, run)
	}
	fence := strings.Repeat("`", longest+1)
	pad := ""
	if text != "" && (strings.ContainsRune("` ", rune(text[0])) || strings.ContainsRune("` ", rune(text[len(text)-1]))) {
		pad = " "
	}
	return fence + pad + text + pad + fence
}

// variantRecords are the records of one row with the same variant, in the
// order they ran.
type variantRecords struct {
	variant string
	list    []*record
}

// collect is the records of one row, by variant in the order they ran.
func collect(all []record, a area, row string) []*variantRecords {
	var found []*variantRecords
	for i := range all {
		r := &all[i]
		if r.area != a || r.row != row {
			continue
		}
		var variant *variantRecords
		for _, v := range found {
			if v.variant == r.variant {
				variant = v
			}
		}
		if variant == nil {
			variant = &variantRecords{variant: r.variant}
			found = append(found, variant)
		}
		variant.list = append(variant.list, r)
	}
	return found
}

// rowTally is what the checks of a row say for a version, over one transport
// or over all.
type rowTally struct {
	run        int // checks that ran, or could not
	notRun     int // of them, those that could not
	applicable int // of them, those the version has
	passed     int
	standard   int // passed the standard way
}

func countOutcomes(found []*variantRecords, version kmipkit.Version, anyTransport bool, t transport) rowTally {
	var result rowTally
	for _, v := range found {
		for _, r := range v.list {
			if r.config.version != version || (!anyTransport && r.config.transport != t) {
				continue
			}
			result.run++
			if r.outcome.kind == outcomeNotRun {
				result.notRun++
			}
			if !r.outcome.counts() {
				continue
			}
			result.applicable++
			if r.outcome.isPass() {
				result.passed++
			}
			if r.outcome.isStandardPass() {
				result.standard++
			}
		}
	}
	return result
}

func markOf(t rowTally) mark {
	switch {
	case t.run == 0, t.applicable == 0 && t.notRun > 0:
		return markNothing
	case t.applicable == 0:
		return markNotApplicable
	case t.standard == t.applicable:
		return markYes
	case t.passed == t.applicable:
		return markFlexible
	case t.passed == 0:
		return markNo
	}
	return markPartial
}

// measured is the mark for a version, and the marks by transport when they
// differ ("" if they agree).
func measured(found []*variantRecords, version kmipkit.Version, transports []transport) (mark, string) {
	overall := markOf(countOutcomes(found, version, true, transportTTLVTLS))
	differ := false
	var each []string
	first := markNothing
	for i, t := range transports {
		m := markOf(countOutcomes(found, version, false, t))
		if i == 0 {
			first = m
		}
		differ = differ || m != first
		each = append(each, t.label()+" "+m.symbol())
	}
	if differ {
		return overall, strings.Join(each, ", ")
	}
	return overall, ""
}

// passedOf is "3/3", or "3/3 (1 🔧)".
func passedOf(found []*variantRecords, version kmipkit.Version) string {
	t := countOutcomes(found, version, true, transportTTLVTLS)
	if t.applicable == 0 {
		return "–"
	}
	flexible := t.passed - t.standard
	if flexible == 0 {
		return fmt.Sprintf("%d/%d", t.passed, t.applicable)
	}
	return fmt.Sprintf("%d/%d (%d 🔧)", t.passed, t.applicable, flexible)
}

// configurations groups the configurations that had the same outcome:
// "KMIP 2.0, every transport; KMIP 2.1 over TTLV/TLS".
func configurations(some, all []config) string {
	if len(some) == len(all) {
		return "every configuration"
	}
	var parts []string
	for _, version := range versionsOf(all) {
		total := 0
		for _, c := range all {
			if c.version == version {
				total++
			}
		}
		var transports []string
		for _, c := range some {
			if c.version == version {
				transports = append(transports, c.transport.label())
			}
		}
		switch {
		case len(transports) == 0:
		case len(transports) == total:
			parts = append(parts, fmt.Sprintf("KMIP %s, every transport", versionLabel(version)))
		default:
			parts = append(parts, fmt.Sprintf("KMIP %s over %s", versionLabel(version),
				strings.Join(transports, " and ")))
		}
	}
	return strings.Join(parts, "; ")
}

// detail writes the variants of one row. With everything, the ones that
// passed too.
func detail(w *strings.Builder, r *run, a area, row string, everything bool) {
	found := collect(r.records, a, row)
	if len(found) == 0 {
		if everything {
			fmt.Fprintf(w, "- **%s**: nothing tried.\n", row)
		}
		return
	}
	fmt.Fprintf(w, "- **%s**\n", row)
	for _, variant := range found {
		allPass := true
		for _, rec := range variant.list {
			allPass = allPass && rec.outcome.isStandardPass()
		}
		if allPass && !everything {
			continue
		}
		sent := cell(variant.list[0].sent)
		if allPass {
			fmt.Fprintf(w, "    - *%s*: pass. Sent: %s.\n", variant.variant, sent)
		} else {
			fmt.Fprintf(w, "    - *%s*. Sent: %s.\n", variant.variant, sent)
			// The outcomes, grouped by equal outcome.
			done := make([]bool, len(variant.list))
			for i := range variant.list {
				if done[i] {
					continue
				}
				text := stable(variant.list[i].outcome.text)
				var same []config
				for j := i; j < len(variant.list); j++ {
					if !done[j] && stable(variant.list[j].outcome.text) == text {
						done[j] = true
						// Two checks of a row may have the same variant.
						if !slices.Contains(same, variant.list[j].config) {
							same = append(same, variant.list[j].config)
						}
					}
				}
				fmt.Fprintf(w, "        - %s: %s\n", configurations(same, r.configs), cell(text))
			}
		}
		if everything {
			var notes []string
			for _, rec := range variant.list {
				for _, n := range rec.notes {
					steady := stable(n)
					seen := false
					for _, have := range notes {
						seen = seen || have == steady
					}
					if !seen {
						notes = append(notes, steady)
					}
				}
			}
			for _, n := range notes {
				fmt.Fprintf(w, "        - noted: %s\n", cell(n))
			}
		}
	}
}

// rowFails: some check of the row that was run did not pass the standard way.
func rowFails(all []record, a area, row string) bool {
	for i := range all {
		if all[i].area == a && all[i].row == row && all[i].outcome.kind != outcomeNotRun &&
			!all[i].outcome.isStandardPass() {
			return true
		}
	}
	return false
}

// tally is what a suite came to: never added to that of another.
type tally struct {
	pass     int // with those that pass only the flexible way
	flexible int
	fail     int
	notRun   int
}

// tried is how many were tried.
func (t tally) tried() int { return t.pass + t.fail }

// recordsOf are the records that count in a suite, in one configuration or in
// all (nil): post-quantum has those of others.
func recordsOf(all []record, of suite, only *config) []*record {
	var found []*record
	for i := range all {
		r := &all[i]
		if (only == nil || r.config == *only) && asksIn(of.key, tableOf(r.area), r.row) {
			found = append(found, r)
		}
	}
	return found
}

func tallyOf(all []record, of suite, only *config) tally {
	var t tally
	for _, r := range recordsOf(all, of, only) {
		switch {
		case !r.outcome.counts():
			t.notRun++
		case r.outcome.isPass():
			t.pass++
			if !r.outcome.isStandardPass() {
				t.flexible++
			}
		default:
			t.fail++
		}
	}
	return t
}

// String is the result of a suite in a line.
func (t tally) String() string {
	return fmt.Sprintf("%d of %d checks pass, %d of them only the flexible way; %d not run",
		t.pass, t.tried(), t.flexible, t.notRun)
}

// doubt is what goes next to the result of a suite with failures, if the
// server has constraints or defaults of its own, or nobody knows.
func (t told) doubt(of tally) string {
	if len(t.warnings) == 0 || of.fail == 0 {
		return ""
	}
	return " (see the WARNING: a failure may be of the server's settings)"
}

// askedSuites are the suites the run was asked for, in their order.
func askedSuites() []suite {
	return slices.DeleteFunc(slices.Clone(suites), func(of suite) bool { return !asksSuite(of.key) })
}

// askedRows are the rows of a table that count in a suite the run was asked
// for.
func askedRows(t *table) []string {
	return slices.DeleteFunc(slices.Clone(t.rows), func(row string) bool { return !asksRow(t, row) })
}

// addColumns writes " Claimed 2.0 | Claimed 2.1 |".
func addColumns(w *strings.Builder, name string, versions []kmipkit.Version) {
	for _, v := range versions {
		fmt.Fprintf(w, " %s %s |", name, versionLabel(v))
	}
}

// render builds the whole results document.
func (r *run) render() string {
	var out strings.Builder
	w := &out
	all := r.records
	server := r.server
	versions := versionsOf(r.configs)
	var transports []transport
	for t := range transportCount {
		for _, c := range r.configs {
			if c.transport == t {
				transports = append(transports, t)
				break
			}
		}
	}

	title := "KMIP server"
	if server.name != "" && server.version == "" {
		title = server.name
	} else if server.name != "" {
		title = server.name + " " + server.version
	}
	fmt.Fprintf(w, "# %s: KMIP interoperability results\n\n", cell(title))

	now := time.Now().UTC().Format("2006-01-02 15:04 UTC")
	fmt.Fprintf(w, "> **Generated file.** Written by `kmipkit-verify-go` (`verifications/runners/go`), with "+
		"KMIPKit %s, on %s. Do not edit it: run the verification again.\n\n",
		kmipkit.LibraryVersion(), now)
	if len(r.settings.warnings) > 0 {
		warnings := make([]string, len(r.settings.warnings))
		for i, text := range r.settings.warnings {
			warnings[i] = cell(text)
		}
		fmt.Fprintf(w, "> [!WARNING]\n> %s\n\n", strings.Join(warnings, "\n>\n> "))
	}
	for _, note := range r.settings.notes {
		fmt.Fprintf(w, "%s\n\n", cell(note))
	}
	w.WriteString("| | |\n|---|---|\n")
	fmt.Fprintf(w, "| Server (from *Query*) | %s %s, vendor identification %s |\n",
		cell(server.name), cell(server.version), codeSpan(server.vendor))
	fmt.Fprintf(w, "| KMIP versions the server offers (*Discover Versions*) | %s |\n", cell(server.versions))
	labels := make([]string, len(r.configs))
	for i, c := range r.configs {
		labels[i] = c.label()
	}
	fmt.Fprintf(w, "| Configurations run | %s |\n", strings.Join(labels, "; "))
	addresses := make([]string, len(transports))
	for i, t := range transports {
		addresses[i] = fmt.Sprintf("%s (%s)", t.label(), t.address())
	}
	fmt.Fprintf(w, "| Transports | %s |\n", strings.Join(addresses, "; "))
	if r.claims != nil {
		fmt.Fprintf(w, "| Claims compared against | %s: %s |\n", markdownCell(r.claims.product), markdownCell(r.claims.source))
	} else {
		w.WriteString("| Claims compared against | None: the tables show only what was measured |\n")
	}
	fmt.Fprintf(w, "\nTo run it again (plus the options that say how to authenticate: `--ca`, `--cert`, "+
		"`--key`...):\n\n"+
		"```bash\n"+
		"kmipkit-verify-go %s\n"+
		"```\n\n", r.command)

	// --- Summary ---
	w.WriteString("## Summary\n\n")
	w.WriteString("A *check* is one thing tried in one configuration (KMIP version, transport and encoding). " +
		"Its outcome is one of: **pass** (the server did it and the result was verified, with " +
		"KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not " +
		"pass that way, and passed with KMIPKit's options to adapt to a server turned on); " +
		"**server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit " +
		"could not write the request or read the response); **wrong result** (everything was " +
		"exchanged, and the result is not what it must be); **not in this version** (KMIPKit says " +
		"the request does not exist in that KMIP version, so nothing was sent); **transport error**; " +
		"**not run** (it needs an option of the run or an operation of the server that is not " +
		"there, and the report says which).\n\n" +
		"Each suite has its own result, of the checks that were tried: what was not run, or is " +
		"not in a version of KMIP, is no failure and is in no total. The results of the suites " +
		"are not added: each says something else.\n\n")
	w.WriteString("Every check is tried **the standard way** first. If it does not pass, it is tried again, " +
		"from the start, **the flexible way**: " + r.flexibleWay() + ". Passing either way counts as " +
		"compatible, and the outcome says which; a check fails only if both ways fail, and then " +
		"the outcome shown is that of the flexible way, the furthest the check got, with the " +
		"standard way's failure as a note (\"the standard way: ...\") when it was another.\n\n")
	w.WriteString("| Suite | Result | Pass | Flexible only | Fail | Not run |\n|---|---:|---:|---:|---:|---:|\n")
	for _, of := range askedSuites() {
		t := tallyOf(all, of, nil)
		fmt.Fprintf(w, "| `%s` | %d of %d%s | %d | %d | %d | %d |\n", of.key, t.pass, t.tried(),
			r.settings.doubt(t), t.pass-t.flexible, t.flexible, t.fail, t.notRun)
	}
	for _, of := range askedSuites() {
		fmt.Fprintf(w, "\n### `%s` in each configuration\n\n%s\n\n"+
			"| Configuration | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | "+
			"Transport error | Not in this version | Not run |\n"+
			"|---|---:|---:|---:|---:|---:|---:|---:|---:|\n", of.key, of.tries)
		for i := range r.configs {
			fmt.Fprintf(w, "| %s |", r.configs[i].label())
			found := recordsOf(all, of, &r.configs[i])
			for _, kind := range []outcomeKind{outcomePass, outcomeFlexible, outcomeRefused, outcomeLibrary,
				outcomeWrong, outcomeTransport, outcomeNotInVersion, outcomeNotRun} {
				count := 0
				for _, r := range found {
					if r.outcome.kind == kind {
						count++
					}
				}
				fmt.Fprintf(w, " %d |", count)
			}
			w.WriteString("\n")
		}
	}
	w.WriteString("\nA check that is the evidence for two tables (for example, *Query Server Information* " +
		"for the operation *Query* and for the base object *Server Information*) is counted in " +
		"both, and one of `post-quantum` also in the suite it is of.\n\n")
	if len(r.leftBehind) > 0 {
		fmt.Fprintf(w, "**Objects the verification could not destroy:** %s\n\n", strings.Join(r.leftBehind, ", "))
	}

	w.WriteString("### How to read the tables\n\n")
	if r.claims != nil {
		w.WriteString("- **Claimed**: what the server's documentation says. ✅ supported, ❌ not implemented, " +
			"N/A not defined in that KMIP version, — not mentioned. An empty cell: the documentation that was transcribed does not cover that KMIP version or that table, and nothing is compared.\n")
	}
	w.WriteString("- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, " +
		"some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did " +
		"not; N/A KMIPKit does not send it in that version because the standard does not define it " +
		"there; · nothing was tried, or it was not run and the list at the end says why. When the transports disagree the cell lists them.\n" +
		"- **Passed**: checks passed / checks run for that version, over every transport; in " +
		"brackets, how many of them only the flexible way.\n")
	if r.claims != nil {
		w.WriteString("- **≠**: what was measured is not what is claimed (or works without being " +
			"documented). Every ≠, 🔧 and ⚠️ is explained in the detail list at the end.\n")
	} else {
		w.WriteString("- **≠**: the transports disagree. Every ≠, 🔧, ❌ and ⚠️ is explained in the detail " +
			"list at the end.\n")
	}
	w.WriteString("\n")

	// --- Tables ---
	number := 0
	// The rows that get a ≠.
	type mismatch struct {
		table int
		row   string
	}
	var mismatches []mismatch
	for t := range tables {
		tb := &tables[t]
		rows := askedRows(tb)
		if len(rows) == 0 {
			continue
		}
		number++
		fmt.Fprintf(w, "## %d. %s\n\n", number, tb.title)
		if r.claims != nil {
			if source := r.claims.sourceOf(tb.area); source != "" {
				fmt.Fprintf(w, "Claims from: %s.\n\n", source)
			}
		}
		fmt.Fprintf(w, "| %s |", tb.heading)
		if r.claims != nil {
			addColumns(w, "Claimed", versions)
		}
		addColumns(w, "Measured", versions)
		addColumns(w, "Passed", versions)
		w.WriteString(" |\n|---|")
		columns := len(versions)*2 + 1
		if r.claims != nil {
			columns = len(versions)*3 + 1
		}
		for range columns {
			w.WriteString(":---:|")
		}
		w.WriteString("\n")
		anyRemark := false
		for _, row := range rows {
			found := collect(all, tb.area, row)
			differs := false
			fmt.Fprintf(w, "| %s |", row)
			if r.claims != nil {
				for _, v := range versions {
					fmt.Fprintf(w, " %s |", r.claims.claim(tb.area, row, v).symbol())
				}
			}
			for _, v := range versions {
				m, breakdown := measured(found, v, transports)
				if r.claims != nil && disagrees(r.claims.claim(tb.area, row, v), m) {
					differs = true
				}
				if breakdown != "" {
					differs = differs || r.claims == nil
					fmt.Fprintf(w, " %s (%s) |", m.symbol(), breakdown)
				} else {
					fmt.Fprintf(w, " %s |", m.symbol())
				}
			}
			for _, v := range versions {
				fmt.Fprintf(w, " %s |", passedOf(found, v))
			}
			if differs {
				w.WriteString(" ≠ |\n")
				mismatches = append(mismatches, mismatch{t, row})
			} else {
				w.WriteString("  |\n")
			}
			if r.claims != nil && r.claims.remark(tb.area, row) != "" {
				anyRemark = true
			}
		}
		if anyRemark {
			w.WriteString("\n")
			for _, row := range rows {
				if remark := r.claims.remark(tb.area, row); remark != "" {
					fmt.Fprintf(w, "- **%s**: %s\n", row, remark)
				}
			}
		}
		w.WriteString("\n")
	}

	// --- Detail ---
	number++
	if r.claims != nil {
		fmt.Fprintf(w, "## %d. Rows where measured and claimed differ\n\n", number)
	} else {
		fmt.Fprintf(w, "## %d. Rows where the transports disagree\n\n", number)
	}
	if len(mismatches) == 0 {
		w.WriteString("None.\n\n")
	}
	for t := range tables {
		titled := false
		for _, m := range mismatches {
			if m.table != t {
				continue
			}
			if !titled {
				fmt.Fprintf(w, "### %s\n\n", tables[t].title)
				titled = true
			}
			// A row that works against the documentation has no failure to
			// show: its passing checks are the evidence.
			detail(w, r, tables[t].area, m.row, !rowFails(all, tables[t].area, m.row))
		}
	}

	number++
	fmt.Fprintf(w, "## %d. Other checks that did not pass the standard way\n\n", number)
	if r.claims != nil {
		w.WriteString("Rows where the outcome is what the documentation says (not implemented, or not " +
			"mentioned and refused) or the documentation does not cover, for the record of what was sent and what came back.\n\n")
	} else {
		w.WriteString("What was sent and what came back.\n\n")
	}
	for t := range tables {
		titled := false
		for _, row := range tables[t].rows {
			mismatched := false
			for _, m := range mismatches {
				mismatched = mismatched || (m.table == t && m.row == row)
			}
			if mismatched || !rowFails(all, tables[t].area, row) {
				continue
			}
			if !titled {
				fmt.Fprintf(w, "### %s\n\n", tables[t].title)
				titled = true
			}
			detail(w, r, tables[t].area, row, false)
		}
	}

	number++
	fmt.Fprintf(w, "## %d. Other checks: those not run, and why\n\n", number)
	var reasons []string
	rowsOf := map[string][]string{}
	for i := range all {
		if all[i].outcome.kind != outcomeNotRun {
			continue
		}
		why := strings.TrimPrefix(all[i].outcome.text, "not run: ")
		if rowsOf[why] == nil {
			reasons = append(reasons, why)
		}
		if !slices.Contains(rowsOf[why], all[i].row) {
			rowsOf[why] = append(rowsOf[why], all[i].row)
		}
	}
	for _, why := range reasons {
		fmt.Fprintf(w, "- %s: %s.\n", cell(why), strings.Join(rowsOf[why], "; "))
	}
	if len(reasons) == 0 {
		w.WriteString("None.\n")
	}
	w.WriteString("\n")

	number++
	fmt.Fprintf(w, "## %d. Every check\n\n"+
		"One line per check: what was sent and, when the check noted something, what the "+
		"server answered. \"pass\" without more means every configuration passed the "+
		"standard way.\n\n", number)
	for t := range tables {
		rows := askedRows(&tables[t])
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(w, "### %s\n\n", tables[t].title)
		for _, row := range rows {
			detail(w, r, tables[t].area, row, true)
		}
	}

	// Rows the checks name that no table has are a mistake in the suite.
	orphans := false
	for i := range all {
		known := false
		for t := range tables {
			known = known || (tables[t].area == all[i].area && tables[t].hasRow(all[i].row))
		}
		if !known {
			fmt.Fprintf(os.Stderr, "kmipkit-verify-go: a check for a row no table has: %s\n", all[i].row)
			orphans = true
		}
	}
	if orphans {
		os.Exit(1)
	}
	return out.String()
}
