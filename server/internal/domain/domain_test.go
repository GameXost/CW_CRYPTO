package domain

import (
	"strings"
	"testing"
)

func TestCredentialBoundaries(t *testing.T) {
	for _, tc := range []struct {
		login, password string
		valid           bool
	}{
		{"a", "p", true}, {strings.Repeat("a", 128), strings.Repeat("p", 1024), true},
		{"", "p", false}, {"a", "", false}, {" a", "p", false}, {"a ", "p", false},
		{"a\x7f", "p", false}, {strings.Repeat("a", 129), "p", false},
		{"a", strings.Repeat("p", 1025), false},
	} {
		if ValidCredentials(tc.login, tc.password) != tc.valid {
			t.Errorf("login %q, password length %d: want valid=%v", tc.login, len(tc.password), tc.valid)
		}
	}
}

func TestVirtualPathBoundaries(t *testing.T) {
	longest := "/" + strings.Repeat("a", MaxPathBytes-1)
	if !ValidPath(longest) {
		t.Error("longest valid path rejected")
	}
	for _, name := range []string{"", "/", "relative", "/a/../b", "/a//b", "/a/", "/a\\b", "/\x00", "/\xff", longest + "a"} {
		if ValidPath(name) {
			t.Errorf("accepted invalid path, length=%d", len(name))
		}
	}
}
