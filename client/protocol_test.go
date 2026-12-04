package client_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cryp/coursework/client"
)

func testAPI(t *testing.T, handler http.HandlerFunc) *client.API {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	api, err := client.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func TestHTTPFailureNeverReportsSuccess(t *testing.T) {
	for _, tc := range []struct {
		code           int
		body, expected string
	}{
		{300, "", "Multiple Choices"}, {403, `{"error":"forbidden here"}`, "forbidden here"}, {503, "plain text", "Service Unavailable"},
	} {
		t.Run(tc.expected, func(t *testing.T) {
			api := testAPI(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			})
			err := api.Delete(context.Background(), "my-token", "/file")
			if err == nil || !strings.Contains(err.Error(), tc.expected) {
				t.Fatalf("delete: %v", err)
			}
		})
	}
}

func TestClientSendsCredentialsAndKeepsTokenOnItsOrigin(t *testing.T) {
	const token = "test-session"
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("followed server redirect")
	}))
	t.Cleanup(redirectTarget.Close)
	api := testAPI(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			if r.Header.Get("Authorization") != "" || r.Header.Get("Content-Type") != "application/json" {
				t.Error("incorrect headers for login")
			}
			_, _ = io.WriteString(w, `{"token":"test-session"}`)
		case "/files":
			if r.Header.Get("Authorization") != "Bearer "+token {
				t.Error("missing session token")
			}
			w.Header().Set("Location", redirectTarget.URL)
			w.WriteHeader(http.StatusTemporaryRedirect)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
		}
	})
	got, err := api.Login(context.Background(), "alice", "secret")
	if err != nil || got != token {
		t.Fatalf("login: %q %v", got, err)
	}
	if _, err := api.List(context.Background(), got); err == nil {
		t.Fatal("redirect accepted")
	}
}

func TestInvalidLoginReply(t *testing.T) {
	for _, body := range []string{"", "{}", "not JSON"} {
		api := testAPI(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) })
		if token, err := api.Login(context.Background(), "name", "password"); err == nil || token != "" {
			t.Fatalf("invalid reply %q: %q, %v", body, token, err)
		}
	}
}

func TestCancelledUploadReturnsAndLocalErrorsAreReported(t *testing.T) {
	api, err := client.New("http://localhost")
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	key := make([]byte, 16)
	if err := api.Upload(context.Background(), "token", "/name", folder, "serpent", key); err == nil {
		t.Fatal("uploaded directory")
	}
	local := filepath.Join(folder, "input")
	if err := os.WriteFile(local, []byte("input"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := api.Upload(ctx, "token", "/name", local, "serpent", key); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled upload: %v", err)
	}
}

func TestKeyFileFormats(t *testing.T) {
	file := filepath.Join(t.TempDir(), "key")
	for _, n := range []int{16, 24, 32} {
		if err := os.WriteFile(file, []byte(strings.Repeat("ab", n)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		key, err := client.ReadKey(file)
		if err != nil || len(key) != n {
			t.Fatalf("%d-byte key: %x %v", n, key, err)
		}
	}
	for _, text := range []string{"", strings.Repeat("ab", 15), strings.Repeat("xy", 16), strings.Repeat("ab", 33), strings.Repeat(" ", 129)} {
		if err := os.WriteFile(file, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := client.ReadKey(file); err == nil {
			t.Fatal("invalid key file accepted")
		}
	}
	if err := client.GenerateKey(file); !errors.Is(err, os.ErrExist) {
		t.Fatalf("key replacement: %v", err)
	}
}

func TestRegistrationConflict(t *testing.T) {
	api := testAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"login already taken"}`)
	})
	err := api.Register(context.Background(), "alice", "password")
	if err == nil || !strings.Contains(err.Error(), "login already taken") {
		t.Fatalf("register: %v", err)
	}
}

func TestKeyFileWithWhitespaceAtReadLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spaced.key")
	key := strings.Repeat("ab", 32)
	for _, size := range []int{128, 129} {
		if err := os.WriteFile(path, []byte(key+strings.Repeat(" ", size-len(key))), 0600); err != nil {
			t.Fatal(err)
		}
		decoded, err := client.ReadKey(path)
		if size == 128 && (err != nil || len(decoded) != 32) {
			t.Fatalf("valid padded key: %x, %v", decoded, err)
		}
		if size == 129 && err == nil {
			t.Fatal("accepted oversized key file")
		}
	}
}
