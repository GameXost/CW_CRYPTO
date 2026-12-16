package client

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
	"time"

	"cryp/coursework/envelope"
	"cryp/coursework/internal/protocol"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func localAPI(t *testing.T) *API {
	t.Helper()
	api, err := New("http://localhost")
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func TestUploadWaitsForServerBeforeSendingBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
	}))
	defer server.Close()
	api, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.NewReader("encrypted data")
	_, err = api.request(t.Context(), http.MethodPut, fileRoute("/taken"), "token", "application/octet-stream", body)
	if err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("повторная загрузка: %v", err)
	}
	if body.Len() != len("encrypted data") {
		t.Error("клиент начал передачу до согласия сервера")
	}
}

func TestUploadRejectsChangedSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	for _, mode := range []string{"ctr", "ofb", "cfb", "cbc", "pcbc"} {
		t.Run(mode, func(t *testing.T) {
			if err := os.WriteFile(path, make([]byte, 100), 0600); err != nil {
				t.Fatal(err)
			}
			api := localAPI(t)
			api.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				defer r.Body.Close()
				// читаем один байт, чтобы запись заголовка в канал ещё не завершилась
				if _, err := io.CopyN(io.Discard, r.Body, 1); err != nil {
					return nil, err
				}
				if err := os.Truncate(path, 0); err != nil {
					return nil, err
				}
				_, err := io.Copy(io.Discard, r.Body)
				if err == nil {
					t.Error("incomplete upload ended with a clean EOF")
				}
				return nil, err
			})
			err := api.Upload(t.Context(), "token", "/input", path, "serpent", mode, make([]byte, 16))
			if !errors.Is(err, errSourceChanged) {
				t.Fatalf("got %v, want a source change error", err)
			}
		})
	}
}

func TestCheckSourceDetectsShortReadAndChangedTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(path, []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := openInput(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.checkSource(1); !errors.Is(err, errSourceChanged) {
		t.Fatalf("short read: %v", err)
	}
	then := f.info.ModTime().Add(-time.Hour)
	if err := os.Chtimes(f.Name(), then, then); err != nil {
		t.Fatal(err)
	}
	if err := f.checkSource(0); !errors.Is(err, errSourceChanged) {
		t.Fatalf("modified timestamp: %v", err)
	}
}

func TestUploadChecksBeforeSending(t *testing.T) {
	api := localAPI(t)
	api.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r.Body.Close()
		t.Error("invalid upload reached HTTP")
		return nil, errors.New("unexpected HTTP request")
	})
	if err := api.Upload(t.Context(), "token", "/x", t.TempDir(), "serpent", "ctr", make([]byte, 16)); err == nil {
		t.Fatal("принят каталог вместо файла")
	}
	f, err := os.CreateTemp(t.TempDir(), "input")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := api.Upload(t.Context(), "token", "/x", f.Name(), "macguffin", "ctr", make([]byte, 24)); err == nil {
		t.Error("MacGuffin accepted a 192-bit key")
	}
	if err := f.Truncate(protocol.MaxUploadBytes - int64(envelope.Overhead) + 1); err != nil {
		t.Fatal(err)
	}
	err = api.Upload(t.Context(), "token", "/x", f.Name(), "serpent", "ctr", make([]byte, 16))
	if err == nil || !strings.Contains(err.Error(), "слишком большой файл") {
		t.Fatalf("expected local size error, got %v", err)
	}
}

func TestDownloadRejectsOversizedResponse(t *testing.T) {
	api := localAPI(t)
	api.http.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, ContentLength: protocol.MaxUploadBytes + 1, Body: http.NoBody}, nil
	})
	dst := filepath.Join(t.TempDir(), "output")
	err := api.Download(t.Context(), "token", "/x", dst, make([]byte, 16))
	if !errors.Is(err, errDownloadTooLarge) {
		t.Fatalf("oversized response: %v", err)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("unexpected output file: %v", err)
	}
}

func TestCancelledUpload(t *testing.T) {
	api := localAPI(t)
	local := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(local, []byte("input"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := api.Upload(ctx, "token", "/name", local, "serpent", "ctr", make([]byte, 16)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled upload: %v", err)
	}
}
