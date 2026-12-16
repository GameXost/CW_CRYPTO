package domain

import (
	"strings"
	"testing"
)

func TestCredentialBoundaries(t *testing.T) {
	tests := []struct {
		name, login, password string
		valid                 bool
	}{
		{"short", "a", "p", true},
		{"at limit", strings.Repeat("a", 128), strings.Repeat("p", 1024), true},
		{"no login", "", "p", false},
		{"no password", "a", "", false},
		{"leading space", " a", "p", false},
		{"trailing space", "a ", "p", false},
		{"control character", "a\x7f", "p", false},
		{"long login", strings.Repeat("a", 129), "p", false},
		{"long password", "a", strings.Repeat("p", 1025), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if ValidCredentials(tc.login, tc.password) != tc.valid {
				t.Errorf("login %q, password length %d: want valid=%v", tc.login, len(tc.password), tc.valid)
			}
		})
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
