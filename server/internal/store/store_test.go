package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cryp/coursework/server/internal/domain"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestLongestVirtualPathRoundTrip(t *testing.T) {
	longest := "/" + strings.Repeat("a", domain.MaxPathBytes-1)
	files := newStore(t)
	want := putFile(t, files, longest, "hello")
	checkList(t, files, want)
}

func TestStoredPathMustBeValidAndMatchItsName(t *testing.T) {
	tests := []struct {
		name, stored, expected string
	}{
		{"wrong hash", "/a", "/b"},
		{"relative path", "relative", "relative"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newStore(t)
			if err := os.MkdirAll(store.dir("demo"), 0700); err != nil {
				t.Fatal(err)
			}
			filename := filepath.Join(store.dir("demo"), diskID(tc.expected))
			if err := os.WriteFile(filename, []byte(tc.stored+"\ndata"), 0600); err != nil {
				t.Fatal(err)
			}
			if f, err := store.Open("demo", tc.expected); err == nil {
				f.Body.Close()
				t.Error("invalid on-disk metadata accepted")
			}
			if _, err := store.List("demo"); err == nil {
				t.Error("invalid on-disk metadata listed")
			}
		})
	}
}

func TestAccountRecordMustContainHashAndSalt(t *testing.T) {
	store := newStore(t)
	for _, record := range []string{`{"salt":"AAAAAAAAAAAAAAAAAAAAAA=="}`, `{"hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`, `invalid-json`} {
		if err := os.WriteFile(filepath.Join(store.accounts, diskID("a")), []byte(record), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Account("a"); err == nil {
			t.Fatal("повреждённая запись принята как корректная")
		}
	}
}
