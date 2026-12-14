package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cybericebox/laboratory/internal/guestagent"
)

func TestRunVersion(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"-version"}, &out); code != 0 || !strings.Contains(out.String(), guestagent.Version) {
		t.Fatalf("code = %d, output %q", code, out.String())
	}
}

func TestRunUsage(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"one", "two"}, &out); code != 2 || !strings.Contains(out.String(), "usage") {
		t.Fatalf("code = %d, output %q", code, out.String())
	}
	if code := run([]string{"-nope"}, &out); code != 2 {
		t.Fatalf("bad flag: code = %d", code)
	}
}
