package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cryp/coursework/client"
	"cryp/coursework/envelope"
	"cryp/coursework/server"
)

func serveFiles(t *testing.T) *client.API {
	t.Helper()
	handler, err := server.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(handler)
	t.Cleanup(httpServer.Close)
	api, err := client.New(httpServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func runCommands(api *client.API, lines ...string) (string, bool) {
	input := strings.NewReader(strings.Join(lines, "\n") + "\n")
	var output strings.Builder
	s := shell{api: api, scanner: bufio.NewScanner(input), output: &output}
	s.run()
	return output.String(), s.failed
}

func TestConsoleFileLifecycle(t *testing.T) {
	api := serveFiles(t)
	dir := t.TempDir()
	local := filepath.Join(dir, "исходный файл.bin")
	remote := "/учёба/мой отчёт.bin"
	content := []byte("данные\x00\xff\n")
	if err := os.WriteFile(local, content, 0600); err != nil {
		t.Fatal(err)
	}

	const password = "консольный пароль"
	for _, algorithm := range []string{"macguffin", "serpent"} {
		t.Run(algorithm, func(t *testing.T) {
			destination := filepath.Join(dir, algorithm)
			key := filepath.Join(dir, algorithm+" ключ.hex")
			script := []string{"register", algorithm, password, "wait", "login", algorithm, password, "list", "wait"}
			script = append(script, "keygen", key)
			script = append(script,
				"put", local, remote, algorithm, key, "wait", "list", "wait",
				"get", remote, destination, key, "wait", "delete", remote, "wait", "list", "exit")
			output, failed := runCommands(api, script...)
			if failed {
				t.Fatal(output)
			}
			for _, want := range []string{
				"Пользователь зарегистрирован.", "Вход выполнен.", "Файл зашифрован и загружен.",
				fmt.Sprintf("%q\t%d байт", remote, len(content)+envelope.Overhead),
				"Файл скачан и расшифрован.", "Файл удалён.",
			} {
				if !strings.Contains(output, want) {
					t.Errorf("missing %q in %s", want, output)
				}
			}
			if strings.Count(output, "Список пуст.") != 2 || strings.Contains(output, password) {
				t.Fatal(output)
			}
			recovered, err := os.ReadFile(destination)
			if err != nil || !bytes.Equal(content, recovered) {
				t.Fatalf("restored %x: %v", recovered, err)
			}
		})
	}
}

func TestConsoleRecoversFromLoginAndFileErrors(t *testing.T) {
	api := serveFiles(t)
	key := filepath.Join(t.TempDir(), "new.key")
	output, failed := runCommands(api,
		"", "help", "unknown", "list", "keygen", "",
		"register", "student", "", "register", "student", "password", "wait",
		"login", "student", "wrong", "list", "wait", "login", "student", "password", "wait",
		"keygen", key, "keygen", key, "delete", "/unknown", "wait",
		"get", "/file", "destination", key+".missing", "wait",
		"put", "source", "/file", "serpent", key+".missing", "wait", "list")
	if !failed {
		t.Fatal("script with errors must report failure")
	}
	for _, want := range []string{"неизвестная команда", "сначала войдите", "требуется значение",
		"введите пароль", "HTTP 401", "вход завершился ошибкой", "Вход выполнен.", "HTTP 404",
		"new.key.missing", "Список пуст."} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in %s", want, output)
		}
	}
	if strings.Count(output, "Ключ сохранён.") != 1 {
		t.Fatalf("overwriting a key must be reported as a failure: %s", output)
	}
	if strings.Contains(output, "Файл скачан") || strings.Contains(output, "Файл зашифрован") {
		t.Fatal("displayed success for failed transfer")
	}
}
