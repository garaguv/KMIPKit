package main

// What a server's documentation says it supports, read from a file, so that
// the report can compare it with what the checks measure. The format is
// described at the top of verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims; it
// is the same file the Rust and C verifiers read.

import (
	"fmt"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// claim is what the documentation says about one row, for one KMIP version.
type claim int

const (
	claimYes           claim = iota // supported
	claimNo                         // not implemented
	claimNotApplicable              // not defined in that KMIP version
	claimUnlisted                   // not mentioned
	// not covered: the file says nothing of that KMIP version, or has no
	// section for the table; nothing is compared
	claimNotCovered
)

// claimRow is the claims about one row.
type claimRow struct {
	area   area
	name   string
	claims []claim // by version, in the order of claims.versions
	remark string
}

type claims struct {
	product  string // the product and version the claims are about
	source   string // where they were read
	versions []kmipkit.Version
	sources  map[area]string
	tables   map[area]bool // the tables the file has a section for
	rows     []*claimRow
}

func (c *claims) findRow(a area, row string) *claimRow {
	for _, r := range c.rows {
		if r.area == a && r.name == row {
			return r
		}
	}
	return nil
}

// readRow reads "Name = claim claim | remark" (already split at " = ").
func (c *claims) readRow(t *table, name, rest string) error {
	if !t.hasRow(name) {
		return fmt.Errorf("the table %s has no row %s", t.key, name)
	}
	values, remark, hasRemark := strings.Cut(rest, " | ")
	var read []claim
	for _, word := range strings.Fields(values) {
		switch word {
		case "yes":
			read = append(read, claimYes)
		case "no":
			read = append(read, claimNo)
		case "n/a":
			read = append(read, claimNotApplicable)
		case "-":
			read = append(read, claimUnlisted)
		default:
			return fmt.Errorf("%s is not yes, no, n/a or -", word)
		}
	}
	// One claim counts for every version.
	if len(read) == 1 {
		for len(read) < len(c.versions) {
			read = append(read, read[0])
		}
	}
	if len(read) != len(c.versions) {
		return fmt.Errorf("%d claims for %d versions", len(read), len(c.versions))
	}
	row := c.findRow(t.area, name)
	if row == nil {
		row = &claimRow{area: t.area, name: name}
		c.rows = append(c.rows, row)
	}
	row.claims = read
	row.remark = ""
	if hasRemark {
		row.remark = strings.TrimSpace(remark)
	}
	return nil
}

// readLine reads one line that is not empty nor a comment.
func (c *claims) readLine(current **table, line string) error {
	if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
		key := strings.TrimSpace(line[1 : len(line)-1])
		*current = nil
		for i := range tables {
			if tables[i].key == key {
				*current = &tables[i]
			}
		}
		if *current == nil {
			return fmt.Errorf("no table is called %s", key)
		}
		c.tables[(*current).area] = true
		return nil
	}
	if name, rest, ok := strings.Cut(line, " = "); ok {
		if *current == nil {
			return fmt.Errorf("a row before any [table]")
		}
		return c.readRow(*current, name, rest)
	}
	key, value, _ := strings.Cut(line, ":")
	value = strings.TrimSpace(value)
	switch {
	case key == "source" && *current == nil:
		c.source = value
		return nil
	case key == "source":
		c.sources[(*current).area] = value
		return nil
	case key == "product" && *current == nil:
		c.product = value
		return nil
	case key == "versions" && *current == nil:
		for _, label := range strings.Fields(value) {
			version, ok := versionFromLabel(label)
			if !ok {
				return fmt.Errorf("%s is not a KMIP version", label)
			}
			if len(c.versions) == len(allVersions) {
				return fmt.Errorf("more versions than KMIPKit speaks")
			}
			c.versions = append(c.versions, version)
		}
		return nil
	}
	return fmt.Errorf("cannot read \"%s\"", line)
}

// parseClaims reads a claims file's text; the error says the line that is
// wrong.
func parseClaims(text string) (*claims, error) {
	c := &claims{sources: map[area]string{}, tables: map[area]bool{}}
	var current *table
	for number, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if err := c.readLine(&current, line); err != nil {
			return nil, fmt.Errorf("line %d: %v", number+1, err)
		}
	}
	if len(c.versions) == 0 {
		return nil, fmt.Errorf("no \"versions:\" line")
	}
	return c, nil
}

// claim is what is claimed about a row in a KMIP version: claimNotCovered
// if the file does not have the version or a section for the table,
// claimUnlisted if it has both and not the row.
func (c *claims) claim(a area, row string, version kmipkit.Version) claim {
	column := -1
	for i, v := range c.versions {
		if v == version {
			column = i
		}
	}
	if column < 0 || !c.tables[a] {
		return claimNotCovered
	}
	found := c.findRow(a, row)
	if found == nil {
		return claimUnlisted
	}
	return found.claims[column]
}

// remark is the remark about a row; empty if there is none.
func (c *claims) remark(a area, row string) string {
	if found := c.findRow(a, row); found != nil {
		return found.remark
	}
	return ""
}

// sourceOf is where the claims of a table were read, or "".
func (c *claims) sourceOf(a area) string { return c.sources[a] }
