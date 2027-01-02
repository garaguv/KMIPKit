package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// The data of streamCases are those of the common tests.
func TestStreamCasesAreThoseOfTheCommonTests(t *testing.T) {
	list, err := os.ReadFile("../../../tests/common/cases.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(string(list), "\ncase envelope_streams_in_pieces\n")
	lines, _, _ := strings.Cut(after, "\ncase ")
	var expected []string
	for line := range strings.Lines(lines) {
		if data, is := strings.CutPrefix(strings.TrimSpace(line), "data "); is {
			expected = append(expected, data)
		}
	}
	var ours []string
	for _, c := range streamCases {
		context := hex.EncodeToString([]byte(c.context))
		if context == "" {
			context = "-"
		}
		ours = append(ours, fmt.Sprintf("%d %d %d %s", c.segment, c.size, c.most, context))
	}
	if !slices.Equal(ours, expected) {
		t.Errorf("%q, and the common tests have %q", ours, expected)
	}
}
