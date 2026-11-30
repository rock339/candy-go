// SPDX-License-Identifier: GPL-3.0-or-later

package utils

import (
	"strings"
	"testing"
)

func TestStateNameSanitizesPathSeparators(t *testing.T) {
	got := stateName("../../etc/passwd")
	if strings.ContainsAny(got, `/\`) || got == "." || got == ".." {
		t.Fatalf("unsafe state name: %q", got)
	}
	if got == stateName(".._.._etc_passwd") {
		t.Fatal("sanitized names must not collide with plain names")
	}
	if got := stateName("a\x00b"); strings.ContainsRune(got, 0) {
		t.Fatalf("control character was not sanitized: %q", got)
	}
}

func TestStateNameKeepsPlainNames(t *testing.T) {
	for _, name := range []string{"node-1", "office_1", "a.b"} {
		if got := stateName(name); got != name {
			t.Fatalf("stateName(%q) = %q", name, got)
		}
	}
	if got := stateName(""); got != "__noname__" {
		t.Fatalf("stateName(\"\") = %q", got)
	}
}
