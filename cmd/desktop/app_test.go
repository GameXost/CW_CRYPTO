package main

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"cryp/coursework/client"
	"cryp/coursework/server"
)

func testApp(t *testing.T) *App {
	t.Helper()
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
	app := &App{api: api}
	t.Cleanup(app.Logout)
	if err := app.Register("demo", "password"); err != nil {
		t.Fatal(err)
	}
	if err := app.Login("demo", "password"); err != nil {
		t.Fatal(err)
	}
	return app
}

func TestFileActions(t *testing.T) {
	app := testApp(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "Мой отчёт.txt")
	dst := filepath.Join(dir, "Новый файл.txt")
	key := filepath.Join(dir, "Ключ 1.hex")
	const remote = "/docs/Отчёт №1.txt"
	const text = "0123456789abcdef"
	if err := os.WriteFile(src, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	if err := client.GenerateKey(key, 256); err != nil {
		t.Fatal(err)
	}
	if err := app.Upload(src, remote, "serpent", "cbc", key); err != nil {
		t.Fatal(err)
	}
	files, err := app.List()
	if err != nil || len(files) != 1 || files[0].Path != remote || files[0].Size != 102 {
		t.Fatalf("list = %v, %v", files, err)
	}
	if err := app.Download(remote, dst, key); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != text {
		t.Fatalf("download = %q, %v", data, err)
	}
	if err := app.Delete(remote); err != nil {
		t.Fatal(err)
	}
	if files, err := app.List(); err != nil || len(files) != 0 {
		t.Fatalf("list after delete = %v, %v", files, err)
	}
}

func TestSessionReset(t *testing.T) {
	app := testApp(t)
	prev, err := app.current()
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Login("demo", "wrong"); err == nil {
		t.Fatal("accepted wrong password")
	}
	if prev.ctx.Err() == nil {
		t.Fatal("old session still active")
	}
	if _, err := app.List(); !errors.Is(err, client.ErrSessionExpired) {
		t.Fatalf("list after failed login = %v", err)
	}
}
