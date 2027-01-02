package main

// What the server applies to every request without being asked: its
// Constraints and its defaults. They change what a check gets, so they are
// looked at before the first one, whatever the suites, and again at the end: a
// run must not leave others, and whoever reads a failure must know that it may
// be theirs. It only reads (docs/decisions/0082).
//
// The counterpart of verifications/runners/rust/src/settings.rs.

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// setting is one of the two things of the whole server.
type setting struct {
	what string
	// each is the tag of one of them inside the structure that has them all.
	each kmipkit.Tag
	// read gives nil if the server has none.
	read  func(client *kmipkit.Client) (*kmipkit.Item, error)
	write func(client *kmipkit.Client, item *kmipkit.Item) error
}

var serverConstraints = setting{
	what: "constraints",
	each: kmipkit.TagConstraint,
	read: func(client *kmipkit.Client) (*kmipkit.Item, error) {
		answer, err := client.GetConstraints(ctx, &kmipkit.GetConstraintsRequest{})
		if err != nil {
			return nil, err
		}
		return wholeSetting(answer.Constraints, answer.UnreadAttributes)
	},
	// With none, they are taken away as the test cases TC-MD-22 to 24 do (no
	// Constraints) and, if a server refuses that, with an empty Constraints
	// (2.1 Table 325 has the field REQUIRED).
	write: func(client *kmipkit.Client, item *kmipkit.Item) error {
		_, err := client.SetConstraints(ctx, &kmipkit.SetConstraintsRequest{Constraints: item})
		if err != nil && item == nil {
			empty := kmipkit.Structure(kmipkit.TagConstraints)
			_, err = client.SetConstraints(ctx, &kmipkit.SetConstraintsRequest{Constraints: empty})
		}
		return err
	},
}

var serverDefaults = setting{
	what: "defaults",
	each: kmipkit.TagObjectDefaults,
	read: func(client *kmipkit.Client) (*kmipkit.Item, error) {
		answer, err := client.Query(ctx, &kmipkit.QueryRequest{
			QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryDefaultsInformation},
		})
		if err != nil {
			return nil, err
		}
		return wholeSetting(answer.DefaultsInformation, answer.UnreadAttributes)
	},
	write: func(client *kmipkit.Client, item *kmipkit.Item) error {
		_, err := client.SetDefaults(ctx, &kmipkit.SetDefaultsRequest{DefaultsInformation: item})
		return err
	},
}

// wholeSetting is what was read, nil if it is empty, if nothing of the answer
// was left unread: the flexible way keeps apart what it does not understand,
// and then this is not all there is.
func wholeSetting(item *kmipkit.Item, unread []*kmipkit.Item) (*kmipkit.Item, error) {
	if len(unread) > 0 {
		return nil, errors.New("a part of the answer could not be read")
	}
	if item == nil || len(item.Items) == 0 {
		return nil, nil
	}
	return item, nil
}

// readNow reads the setting on a connection of its own.
func (of setting) readNow(c config, w way) (*kmipkit.Item, error) {
	client, err := connect(c.transport, c.version, w, reach{})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return of.read(client)
}

// writeNow writes it, on a connection of its own.
func (of setting) writeNow(c config, w way, item *kmipkit.Item) error {
	client, err := connect(c.transport, c.version, w, reach{})
	if err != nil {
		return err
	}
	defer client.Close()
	return of.write(client, item)
}

type foundKind int

const (
	foundNone       foundKind = iota // the server says that it has none
	foundSome                        // it has, and which
	foundNoFunction                  // it has no such function, or no version of the run has it
	foundUnreadable                  // nobody knows, and why
)

// foundSetting is what was found of a setting, at one moment.
type foundSetting struct {
	kind foundKind
	item *kmipkit.Item // whole, to be compared and never shown (foundSome)
	text string        // in words, to be shown (foundSome), or why (foundUnreadable)
}

// serverSettings are the constraints and the defaults, at one moment.
type serverSettings struct{ constraints, defaults foundSetting }

// told is what the screen and the report say of them.
type told struct {
	// warnings are what may change the results, or did change during the run.
	warnings []string
	// notes are that they were looked at, and there is nothing to warn of.
	notes []string
}

// lookAtSettings asks the server, in the newest version of the run that has
// each.
func lookAtSettings(configs []config) serverSettings {
	return serverSettings{serverConstraints.look(configs), serverDefaults.look(configs)}
}

func (of setting) look(configs []config) foundSetting {
	// The newest version first, and the first transport of each.
	newest := slices.Clone(configs)
	slices.SortStableFunc(newest, func(a, b config) int { return int(b.version) - int(a.version) })
	newest = slices.CompactFunc(newest, func(a, b config) bool { return a.version == b.version })
versions:
	for _, c := range newest {
		why := ""
		for _, w := range []way{wayStandard, wayFlexible} {
			item, err := of.readNow(c, w)
			if err == nil && item == nil {
				return foundSetting{kind: foundNone}
			}
			if err == nil {
				return foundSetting{kind: foundSome, item: item, text: of.words(item)}
			}
			failed := failure(err)
			if failed.Kind == kmipkit.StatusInvalidRequest && failed.NotInVersion {
				continue versions
			}
			if failed.Kind == kmipkit.StatusServer &&
				(failed.ResultReason == kmipkit.ResultReasonOperationNotSupported ||
					failed.ResultReason == kmipkit.ResultReasonFeatureNotSupported) {
				return foundSetting{kind: foundNoFunction}
			}
			why = failed.Message
		}
		return foundSetting{kind: foundUnreadable, text: why}
	}
	return foundSetting{kind: foundNoFunction}
}

// before is what is said of them before the checks.
func (now serverSettings) before() told {
	var t told
	for _, one := range []struct {
		what  string
		found foundSetting
	}{{serverConstraints.what, now.constraints}, {serverDefaults.what, now.defaults}} {
		switch one.found.kind {
		case foundNone:
			t.notes = append(t.notes, fmt.Sprintf(
				"The server says that it has no %s of its own: it was asked before the checks.", one.what))
		case foundNoFunction:
			t.notes = append(t.notes, fmt.Sprintf("The server has no way to say its %s: it was asked before "+
				"the checks. If it has any, a failure may be theirs.", one.what))
		case foundSome:
			t.warnings = append(t.warnings, fmt.Sprintf("The server has %s of its own: %s. They apply to what "+
				"this program asks too: the server may refuse a request or fill it in, so a failure may be "+
				"theirs.", one.what, one.found.text))
		case foundUnreadable:
			t.warnings = append(t.warnings, fmt.Sprintf("Nobody knows whether the server has %s of its own: "+
				"they could not be read (%s). If it has, a failure may be theirs.", one.what, one.found.text))
		}
	}
	return t
}

// changed is one warning for each that is not what it was before the checks.
// What was not known before cannot be compared.
func (had serverSettings) changed(now serverSettings) []string {
	inWords := func(found foundSetting) string {
		switch found.kind {
		case foundNone:
			return "none"
		case foundNoFunction:
			return "the server no longer says"
		case foundUnreadable:
			return fmt.Sprintf("they could not be read (%s)", found.text)
		}
		return found.text
	}
	var warnings []string
	for _, one := range []struct {
		what        string
		before, now foundSetting
	}{
		{serverConstraints.what, had.constraints, now.constraints},
		{serverDefaults.what, had.defaults, now.defaults},
	} {
		known := one.before.kind == foundNone || one.before.kind == foundSome
		if known && (one.before.kind != one.now.kind || !itemEqual(one.before.item, one.now.item)) {
			warnings = append(warnings, fmt.Sprintf("The %s of the server are not those of before the run. "+
				"Before: %s. Now: %s. If nobody else changed them, put them back by hand.",
				one.what, inWords(one.before), inWords(one.now)))
		}
	}
	return warnings
}

// words are the constraints, or the defaults, in words: the types of object
// and the attributes. The names of the groups, and the values that may say
// something of somebody, are not in them.
func (of setting) words(item *kmipkit.Item) string {
	var all []string
	for _, one := range item.Children(of.each) {
		var types []string
		for _, objectType := range slices.Concat(one.Children(kmipkit.TagObjectType),
			one.Child(kmipkit.TagObjectTypes).Children(kmipkit.TagObjectType)) {
			value, _ := objectType.AsEnumeration()
			types = append(types, enumName(kmipkit.TagObjectType, value))
		}
		words := "every type of object"
		if len(types) > 0 {
			words = strings.Join(types, ", ")
		}
		if groups := one.Child(kmipkit.TagObjectGroups); groups != nil {
			words += fmt.Sprintf(" in %d object groups", len(groups.Items))
		}
		if attributes := one.Child(kmipkit.TagAttributes); attributes != nil && len(attributes.Items) > 0 {
			var each []string
			for _, attribute := range attributes.Items {
				each = append(each, attributeWords(attribute))
			}
			words += fmt.Sprintf(" (%s)", strings.Join(each, ", "))
		}
		all = append(all, words)
	}
	return strings.Join(all, "; ")
}

// attributeWords is an attribute, with its value only if it says nothing of
// anybody.
func attributeWords(attribute *kmipkit.Item) string {
	name := tagLabel(attribute.Tag)
	switch attribute.Tag {
	case kmipkit.TagCryptographicAlgorithm:
		if value, ok := attribute.AsEnumeration(); ok {
			return name + " " + enumName(attribute.Tag, value)
		}
	case kmipkit.TagCryptographicLength:
		if value, ok := attribute.AsInteger(); ok {
			return fmt.Sprintf("%s %d", name, value)
		}
	case kmipkit.TagSensitive, kmipkit.TagExtractable:
		if value, ok := attribute.AsBoolean(); ok {
			return fmt.Sprintf("%s %t", name, value)
		}
	}
	return name + ", whose value is not shown"
}
