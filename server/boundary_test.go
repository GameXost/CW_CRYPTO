package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
		c := credentials{Login: tc.login, Password: tc.password}
		if c.valid() != tc.valid {
			t.Errorf("login %q, password length %d: want valid=%v", tc.login, len(tc.password), tc.valid)
		}
	}
}

func TestVirtualPathBoundaries(t *testing.T) {
	longest := "/" + strings.Repeat("a", maxPathBytes-1)
	if !validPath(longest) {
		t.Error("longest valid path rejected")
	}
	for _, name := range []string{"", "/", "relative", "/a/../b", "/a//b", "/a/", "/a\\b", "/\x00", "/\xff", longest + "a"} {
		if validPath(name) {
			t.Errorf("accepted invalid path, length=%d", len(name))
		}
	}
	files := fileStore{root: t.TempDir()}
	if err := files.put("alice", longest, strings.NewReader("hello")); err != nil {
		t.Fatal(err)
	}
	list, err := files.list("alice")
	if err != nil || len(list) != 1 || list[0] != (FileInfo{Path: longest, Size: 5}) {
		t.Fatalf("long path round trip: len=%d err=%v", len(list), err)
	}
}

func TestStoredPathMustBeValidAndMatchItsName(t *testing.T) {
	for _, tc := range []struct{ stored, expected string }{{"/a", "/b"}, {"relative", "relative"}} {
		filename := filepath.Join(t.TempDir(), diskID(tc.expected))
		if err := os.WriteFile(filename, []byte(tc.stored+"\ndata"), 0600); err != nil {
			t.Fatal(err)
		}
		if f, _, err := openRecord(filename); err == nil {
			f.Close()
			t.Error("invalid on-disk metadata accepted")
		}
	}
}

func TestAccountRecordMustContainHashAndSalt(t *testing.T) {
	store := accounts{dir: t.TempDir()}
	for _, record := range []string{`{"salt":"AAAAAAAAAAAAAAAAAAAAAA=="}`, `{"hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`, `invalid-json`} {
		if err := os.WriteFile(filepath.Join(store.dir, diskID("a")), []byte(record), 0600); err != nil {
			t.Fatal(err)
		}
		if err := store.verify(credentials{"a", "password"}); err == nil || errors.Is(err, errInvalidCredentials) {
			t.Fatalf("corrupt account reported as normal login: %v", err)
		}
	}
}

func TestSessionExpiryAndCleanup(t *testing.T) {
	s := sessions{tokens: make(map[[sha256.Size]byte]session)}
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)
	expired := strings.Repeat("x", 43)
	expiredKey := sha256.Sum256([]byte(expired))
	live := strings.Repeat("y", 43)
	liveKey := sha256.Sum256([]byte(live))
	s.tokens[expiredKey] = session{"old", past}
	s.tokens[liveKey] = session{"kept", future}
	token := s.issue("new")
	if _, ok := s.tokens[expiredKey]; ok {
		t.Fatal("expired session leaked after sweep")
	}
	if user, ok := s.lookup(live); !ok || user != "kept" {
		t.Fatal("sweep revoked a live session")
	}
	if user, ok := s.lookup(token); !ok || user != "new" {
		t.Fatal("fresh session unavailable")
	}
	s.tokens[expiredKey] = session{"expired", past}
	if _, ok := s.lookup(expired); ok {
		t.Fatal("expired token accepted")
	}
	if _, ok := s.lookup("short"); ok {
		t.Fatal("malformed token accepted")
	}
}

type disconnectedResponse struct{ *httptest.ResponseRecorder }

func (disconnectedResponse) Write([]byte) (int, error) { return 0, errors.New("interrupted write") }

func TestHTTPErrorBoundaries(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	status(t, api.call("POST", "/register", "", strings.NewReader("not JSON")), 400)
	status(t, api.call("POST", "/register", "", strings.NewReader("{}")), 400)
	req := httptest.NewRequest("GET", "/files", nil)
	req.Header.Set("Authorization", "Basic "+token)
	res := httptest.NewRecorder()
	api.handler.ServeHTTP(res, req)
	status(t, res, 401)

	req = httptest.NewRequest("PUT", "/file?path=/boundary", interruptedReader{})
	req.ContentLength = maxUploadBytes
	req.Header.Set("Authorization", "Bearer "+token)
	res = httptest.NewRecorder()
	api.handler.ServeHTTP(res, req)
	status(t, res, 500)
	status(t, api.call("PUT", "/file?path=/ok", token, strings.NewReader("hello")), 201)

	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(old) })
	status(t, api.call("GET", "/file?path=/ok", token, nil), 200)
	if logs.Len() != 0 {
		t.Fatalf("successful download logged as interrupted: %s", logs.String())
	}
	req = httptest.NewRequest("GET", "/file?path=/ok", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	api.handler.ServeHTTP(disconnectedResponse{httptest.NewRecorder()}, req)
	if !strings.Contains(logs.String(), "file transfer interrupted") {
		t.Error("write error missing from log")
	}
	logs.Reset()
	ctx := t.Context()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	api.handler.ServeHTTP(disconnectedResponse{httptest.NewRecorder()}, req.WithContext(cancelled))
	if logs.Len() != 0 {
		t.Fatalf("client cancellation logged as storage problem: %s", logs.String())
	}
}
