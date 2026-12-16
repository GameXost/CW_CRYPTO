package client_test

import (
	"bytes"
	"errors"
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

func accountToken(t testing.TB, api *client.API, login string) string {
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

func TestEncryptedTransfer(t *testing.T) {
	handler, err := server.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	api := testAPI(t, handler.ServeHTTP)
	token := accountToken(t, api, "alice")
	ctx := t.Context()
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "исходник"), filepath.Join(dir, "копия")
	const remote = "/docs/данные + 1.bin"
	plain := bytes.Repeat([]byte("binary\x00\xff"), 128)
	key := bytes.Repeat([]byte{1}, 16)
	if err := os.WriteFile(src, plain, 0600); err != nil {
		t.Fatal(err)
	}
	if err := api.Upload(ctx, token, remote, src, "serpent", "ctr", key); err != nil {
		t.Fatal(err)
	}

	// читаем ответ сервера до расшифрования клиентом
	req := httptest.NewRequest(http.MethodGet, "/file?path="+url.QueryEscape(remote), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != 200 || res.Body.Len() != len(plain)+envelope.Overhead || bytes.Contains(res.Body.Bytes(), plain) {
		t.Fatalf("на сервере ожидался контейнер, статус %d, размер %d", res.Code, res.Body.Len())
	}

	if err := api.Download(ctx, "expired", remote, dst, key); !errors.Is(err, client.ErrSessionExpired) {
		t.Fatalf("получение файла с недействительным токеном: %v", err)
	}
	if err := api.Download(ctx, token, remote, dst, make([]byte, 16)); err == nil {
		t.Fatal("принят неверный ключ")
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("после ошибки остался файл: %v", err)
	}
	if err := api.Download(ctx, token, remote, dst, key); err != nil {
		t.Fatal(err)
	}
	if err := api.Download(ctx, token, remote, dst, key); err == nil {
		t.Fatal("перезаписан существующий файл")
	}
}
