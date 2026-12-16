package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cryp/coursework/client"
	"cryp/coursework/server"
)

func serveFiles(t *testing.T) *client.API {
	t.Helper()
	handler, err := server.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return consoleAPI(t, handler)
}

func consoleAPI(t *testing.T, handler http.Handler) *client.API {
	t.Helper()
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
	content := []byte("0123456789abcdef")
	if err := os.WriteFile(local, content, 0600); err != nil {
		t.Fatal(err)
	}

	const password = "консольный пароль"
	const login = "student"
	key := filepath.Join(dir, "мой ключ.hex")
	copyPath := filepath.Join(dir, "копия")
	// вход должен дождаться регистрации даже без wait
	out, failed := runCommands(api,
		"register", login, password, "login", login, password,
		"keygen", key, "put", local, remote, "serpent cbc", key, "wait",
		"list", "wait", "get", remote, copyPath, key, "wait",
		"delete", remote, "wait", "list", "exit")
	if strings.Contains(out, password) {
		t.Fatal("пароль попал в вывод")
	}
	if failed {
		t.Fatal(out)
	}
	for _, want := range []string{
		"Пользователь зарегистрирован.", "Вход выполнен.", "Файл зашифрован и загружен.",
		fmt.Sprintf("%q\t102 байт", remote), "Файл скачан и расшифрован.", "Файл удалён.", "Список пуст.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("нет %q в выводе %s", want, out)
		}
	}
	recovered, err := os.ReadFile(copyPath)
	if err != nil || !bytes.Equal(content, recovered) {
		t.Fatalf("содержимое копии не совпало: %v", err)
	}
}

func TestConsoleKeySizes(t *testing.T) {
	for _, bits := range []int{128, 192, 256} {
		path := filepath.Join(t.TempDir(), "key.hex")
		out, failed := runCommands(nil, fmt.Sprintf("KEYGEN  %d", bits), path)
		key, err := client.ReadKey(path)
		if failed || err != nil || len(key)*8 != bits {
			t.Errorf("got %d bits, want %d, err %v, output %s", len(key)*8, bits, err, out)
		}
	}
}

func TestInvalidLoginClearsPreviousSession(t *testing.T) {
	api := serveFiles(t)
	tests := []struct {
		name, login, password string
	}{
		{"empty-login", "", "demo"},
		{"empty-password", "other", ""},
		{"wrong-password", "wrong-password", "invalid"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, failed := runCommands(api,
				"register", tc.name, "demo", "login", tc.name, "demo", "wait",
				"login", tc.login, tc.password, "wait", "list", "wait")
			if !failed || !strings.Contains(out, "Вход выполнен.") ||
				!strings.Contains(out, "сначала войдите") || strings.Contains(out, "Список пуст.") {
				t.Fatal(out)
			}
		})
	}
}

func TestEmptyLoginConsumesScriptPassword(t *testing.T) {
	for _, cmd := range []string{"login", "register"} {
		t.Run(cmd, func(t *testing.T) {
			out, failed := runCommands(nil, cmd, "", "Demo-Marker", cmd, "", "help", "exit")
			if !failed || strings.Count(out, "требуется значение поля") != 2 ||
				strings.Contains(strings.ToLower(out), "demo-marker") || strings.Contains(out, "зарегистрироваться") {
				t.Fatal("при пустом логине строка пароля должна остаться частью команды")
			}
		})
	}
}

func TestSessionRejectedByServer(t *testing.T) {
	api := consoleAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			fmt.Fprint(w, `{"token":"expired"}`)
		case "/files":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			t.Errorf("неожиданный запрос %s", r.URL.Path)
		}
	}))
	out, failed := runCommands(api, "login", "demo", "password", "list", "wait", "list", "wait")
	if !failed || strings.Count(out, "HTTP 401") != 1 || !strings.Contains(out, "сначала войдите") {
		t.Fatal(out)
	}
}

func TestScriptKeepsFileArgumentsTogether(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"put", []string{"put", "", "/file", "serpent", "help"}},
		{"get", []string{"get", "/file", "help", "key"}},
		{"delete", []string{"delete", "help"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, failed := runCommands(nil, tc.args...)
			if !failed || strings.Contains(out, "зарегистрироваться") || strings.Contains(out, "неизвестная команда") {
				t.Fatal(out)
			}
		})
	}
}

func TestConsoleInputErrors(t *testing.T) {
	tests := []struct {
		name  string
		input []string
		want  string
	}{
		{"unsupported key", []string{"keygen 64"}, "неизвестная команда"},
		{"existing key", []string{"keygen", t.TempDir()}, "Ошибка:"},
		{"invalid mode syntax", []string{"put", "local", "/x", "serpent cbc extra", "key"}, "укажите шифр"},
		{"no-session", []string{"list"}, "сначала войдите"},
		{"key-path", []string{"keygen", ""}, "требуется значение"},
		{"no-password", []string{"register", "student", ""}, "введите пароль"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, failed := runCommands(nil, append(tc.input, "help")...)
			if !failed || !strings.Contains(out, tc.want) || !strings.Contains(out, "зарегистрироваться") {
				t.Fatal(out)
			}
		})
	}
}

func TestConsoleRecoversAfterFailedLogin(t *testing.T) {
	api := serveFiles(t)
	out, failed := runCommands(api, "register", "student", "password", "wait",
		"login", "student", "wrong", "wait", "list", "wait",
		"login", "student", "password", "list", "wait")
	if !failed {
		t.Fatal("ошибка первого входа потеряна")
	}
	for _, want := range []string{"HTTP 401", "сначала войдите", "Вход выполнен.", "Список пуст."} {
		if !strings.Contains(out, want) {
			t.Errorf("нет %q в выводе %s", want, out)
		}
	}
}

func TestConsoleFileErrors(t *testing.T) {
	api := serveFiles(t)
	if err := api.Register(t.Context(), "student", "password"); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "missing.key")
	tests := []struct {
		name          string
		command       []string
		want, success string
	}{
		{"delete", []string{"delete", "/unknown"}, "HTTP 404", "Файл удалён"},
		{"get", []string{"get", "/file", "destination", key}, "missing.key", "Файл скачан"},
		{"put", []string{"put", "source", "/file", "serpent", key}, "missing.key", "Файл зашифрован"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			script := append([]string{"login", "student", "password"}, tc.command...)
			out, failed := runCommands(api, append(script, "wait", "list", "wait")...)
			if !failed || !strings.Contains(out, tc.want) || strings.Contains(out, tc.success) || !strings.Contains(out, "Список пуст.") {
				t.Fatal(out)
			}
		})
	}
}
