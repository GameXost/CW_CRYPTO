package client_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cryp/coursework/client"
)

func testAPI(t testing.TB, handler http.HandlerFunc) *client.API {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	api, err := client.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func TestRegistrationErrors(t *testing.T) {
	tests := []struct {
		code           int
		body, expected string
	}{
		{300, "", "Multiple Choices"},
		{409, `{"error":"login already taken"}`, "login already taken"},
		{503, "plain text", "Service Unavailable"},
	}

	for _, tc := range tests {
		t.Run(tc.expected, func(t *testing.T) {
			api := testAPI(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			})
			err := api.Register(t.Context(), "alice", "password")
			if err == nil || !strings.Contains(err.Error(), tc.expected) {
				t.Fatalf("register: %v", err)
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
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 2 ||
				body["login"] != "alice" || body["password"] != "secret" {
				t.Error("неверный формат данных для входа")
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
	got, err := api.Login(t.Context(), "alice", "secret")
	if err != nil || got != token {
		t.Fatalf("login: %q %v", got, err)
	}
	if _, err := api.List(t.Context(), got); err == nil {
		t.Fatal("redirect accepted")
	}
}

func TestInvalidLoginReply(t *testing.T) {
	for _, body := range []string{"", "{}", "not JSON"} {
		api := testAPI(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) })
		if token, err := api.Login(t.Context(), "name", "password"); err == nil || token != "" {
			t.Fatalf("invalid reply %q: %q, %v", body, token, err)
		}
	}
}
