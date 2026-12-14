package client_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"cryp/coursework/client"
	"cryp/coursework/envelope"
	"cryp/coursework/server"
)

func accountToken(t *testing.T, api *client.API, login string) string {
	t.Helper()
	const password = "long demo password"
	if err := api.Register(t.Context(), login, password); err != nil {
		t.Fatal(err)
	}
	token, err := api.Login(t.Context(), login, password)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func checkStoredContainer(t *testing.T, srv *httptest.Server, token, remote string, plain []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/file?path="+url.QueryEscape(remote), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET: %s", resp.Status)
	}
	stored, err := io.ReadAll(resp.Body)
	if err != nil || len(stored) != len(plain)+envelope.Overhead || bytes.Contains(stored, plain[:256]) {
		t.Fatalf("unexpected stored bytes: len=%d, err=%v", len(stored), err)
	}
}

func TestFileWorkflow(t *testing.T) {
	handler, err := server.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	api, err := client.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	alice := accountToken(t, api, "alice")
	bob := accountToken(t, api, "bob")
	dir := t.TempDir()
	plain := bytes.Repeat([]byte("a binary file\x00\xff\n"), 1000)
	src := filepath.Join(dir, "пример с пробелом")
	keyFile := filepath.Join(dir, "key")
	remote := "/docs/данные + 1.bin"
	if err := os.WriteFile(src, plain, 0600); err != nil {
		t.Fatal(err)
	}
	if err := client.GenerateKey(keyFile, 128); err != nil {
		t.Fatal(err)
	}
	key, err := client.ReadKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []string{"macguffin", "serpent"} {
		t.Run(algorithm, func(t *testing.T) {
			ctx := t.Context()
			dst := filepath.Join(t.TempDir(), "копия")
			if err := api.Upload(ctx, alice, remote, src, algorithm, "ctr", key); err != nil {
				t.Fatal(err)
			}
			files, err := api.List(ctx, alice)
			if err != nil || len(files) != 1 || files[0].Path != remote || files[0].Size != int64(len(plain)+envelope.Overhead) {
				t.Fatalf("list = %v, %v", files, err)
			}
			checkStoredContainer(t, srv, alice, remote, plain)
			if err := api.Download(ctx, bob, remote, dst, key); err == nil {
				t.Fatal("another user read the file")
			}
			if err := api.Download(ctx, alice, remote, dst, make([]byte, 16)); err == nil {
				t.Fatal("wrong key accepted")
			}
			if _, err := os.Stat(dst); !os.IsNotExist(err) {
				t.Fatalf("failed download published a file: %v", err)
			}
			if err := api.Download(ctx, alice, remote, dst, key); err != nil {
				t.Fatal(err)
			}
			result, err := os.ReadFile(dst)
			if err != nil || !bytes.Equal(result, plain) {
				t.Fatalf("restored bytes differ: %v", err)
			}
			if err := api.Download(ctx, alice, remote, dst, key); err == nil {
				t.Fatal("overwrote existing file")
			}
			if err := api.Delete(ctx, alice, remote); err != nil {
				t.Fatal(err)
			}
			files, err = api.List(ctx, alice)
			if err != nil || len(files) != 0 {
				t.Fatalf("after deletion: %v, %v", files, err)
			}
		})
	}
}
