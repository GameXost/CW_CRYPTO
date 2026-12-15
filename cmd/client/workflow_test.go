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
	"cryp/coursework/envelope"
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
	content := []byte("данные\x00\xff\n")
	if err := os.WriteFile(local, content, 0600); err != nil {
		t.Fatal(err)
	}

	const password = "консольный пароль"
	for _, run := range []struct {
		login, selection string
		addedBytes       int
	}{
		{"macguffin", "macguffin", 0},
		{"serpent", "serpent", 0},
		{"macguffin-cbc", "macguffin cbc", 1 + 8 - len(content)%8},
		{"serpent-ofb", "serpent ofb", 1},
	} {
		t.Run(run.login, func(t *testing.T) {
			destination := filepath.Join(dir, run.login)
			key := filepath.Join(dir, run.login+" ключ.hex")
			// вход без wait должен дождаться регистрации того же пользователя
			script := []string{"register", run.login, password, "login", run.login, password, "list", "wait"}
			script = append(script, "keygen", key)
			script = append(script,
				"put", local, remote, run.selection, key, "wait", "list", "wait",
				"get", remote, destination, key, "wait", "delete", remote, "wait", "list", "exit")
			output, failed := runCommands(api, script...)
			if failed {
				t.Fatal(output)
			}
			for _, want := range []string{
				"Пользователь зарегистрирован.", "Вход выполнен.", "Файл зашифрован и загружен.",
				fmt.Sprintf("%q\t%d байт", remote, len(content)+envelope.Overhead+run.addedBytes),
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

func TestConsoleKeySizes(t *testing.T) {
	for _, bits := range []int{128, 192, 256} {
		path := filepath.Join(t.TempDir(), "key.hex")
		out, failed := runCommands(nil, fmt.Sprintf("KEYGEN  %d", bits), path)
		key, err := client.ReadKey(path)
		if failed || err != nil || len(key)*8 != bits {
			t.Errorf("got %d bits, want %d, err %v, output %s", len(key)*8, bits, err, out)
		}
	}
	if _, failed := runCommands(nil, "keygen 64", "exit"); !failed {
		t.Fatal("unsupported key length accepted")
	}
}

func TestInvalidLoginClearsPreviousSession(t *testing.T) {
	api := serveFiles(t)
	for _, tc := range []struct {
		name, login, password string
	}{
		{"empty-login", "", "demo"},
		{"empty-password", "other", ""},
		{"wrong-password", "wrong-password", "invalid"},
	} {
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
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"put", []string{"put", "", "/file", "serpent", "help"}},
		{"get", []string{"get", "/file", "help", "key"}},
		{"delete", []string{"delete", "help"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, failed := runCommands(nil, tc.args...)
			if !failed || strings.Contains(out, "зарегистрироваться") || strings.Contains(out, "неизвестная команда") {
				t.Fatal(out)
			}
		})
	}
}

func TestConsoleInputErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []string
		want  string
	}{
		{"unknown", []string{"unknown"}, "неизвестная команда"},
		{"no-session", []string{"list"}, "сначала войдите"},
		{"key-path", []string{"keygen", ""}, "требуется значение"},
		{"no-password", []string{"register", "student", ""}, "введите пароль"},
	} {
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
	for _, tc := range []struct {
		name          string
		command       []string
		want, success string
	}{
		{"delete", []string{"delete", "/unknown"}, "HTTP 404", "Файл удалён"},
		{"get", []string{"get", "/file", "destination", key}, "missing.key", "Файл скачан"},
		{"put", []string{"put", "source", "/file", "serpent", key}, "missing.key", "Файл зашифрован"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := append([]string{"login", "student", "password"}, tc.command...)
			out, failed := runCommands(api, append(script, "wait", "list", "wait")...)
			if !failed || !strings.Contains(out, tc.want) || strings.Contains(out, tc.success) || !strings.Contains(out, "Список пуст.") {
				t.Fatal(out)
			}
		})
	}
}
