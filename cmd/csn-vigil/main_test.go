package main

import (
	"reflect"
	"testing"

	"csn-vigil/tests/testutil"
)

// This file sits next to main.go because package main cannot be imported from
// the tests directory.

func TestParseFlags(t *testing.T) {
	defer testutil.Pending(t)
	got, err := parseFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.CasePath != "./csn-vigil-case.db" || got.Listen != "127.0.0.1:8443" || len(got.Scope) != 0 || got.NoOpen {
		t.Errorf("defaults = %+v", got)
	}

	got, err = parseFlags([]string{"--case", "x.db", "--listen", "127.0.0.1:9000", "--scope", "example.com, 198.51.100.0/24,", "--no-open"})
	if err != nil {
		t.Fatal(err)
	}
	want := config{CasePath: "x.db", Listen: "127.0.0.1:9000", Scope: []string{"example.com", "198.51.100.0/24"}, NoOpen: true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	for _, bad := range [][]string{{"--nope"}, {"leftover"}} {
		if _, err := parseFlags(bad); err == nil {
			t.Errorf("parseFlags(%v): want an error", bad)
		}
	}
}
