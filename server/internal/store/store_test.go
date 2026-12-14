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
	if err := files.Put("alice", longest, strings.NewReader("hello")); err != nil {
		t.Fatal(err)
	}
	list, err := files.List("alice")
	if err != nil || len(list) != 1 || list[0] != (domain.File{Path: longest, Size: 5}) {
		t.Fatalf("long path round trip: len=%d err=%v", len(list), err)
	}
}

func TestStoredPathMustBeValidAndMatchItsName(t *testing.T) {
	for _, tc := range []struct{ stored, expected string }{{"/a", "/b"}, {"relative", "relative"}} {
		store := newStore(t)
		if err := os.MkdirAll(store.dir("demo"), 0700); err != nil {
			t.Fatal(err)
		}
		filename := filepath.Join(store.dir("demo"), diskID(tc.expected))
		if err := os.WriteFile(filename, []byte(tc.stored+"\ndata"), 0600); err != nil {
			t.Fatal(err)
		}
		if f, _, err := store.Open("demo", tc.expected); err == nil {
			f.Close()
			t.Error("invalid on-disk metadata accepted")
		}
		if _, err := store.List("demo"); err == nil {
			t.Error("invalid on-disk metadata listed")
		}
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
