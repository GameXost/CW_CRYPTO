package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"cryp/coursework/client"
)

func TestCommandsKeepLoginSelectedAtSubmission(t *testing.T) {
	var output strings.Builder
	s := shell{output: &output}
	first := &session{ready: make(chan struct{})}
	second := &session{ready: make(chan struct{})}
	echoToken := func(_ context.Context, token string) (string, error) { return token, nil }
	s.session = first
	s.authenticated("first", echoToken)
	s.session = second
	s.authenticated("second", echoToken)
	second.token = "second-token"
	close(second.ready)
	first.token = "first-token"
	close(first.ready)
	s.results(true)
	if !strings.Contains(output.String(), "[1] first: first-token") || !strings.Contains(output.String(), "[2] second: second-token") {
		t.Fatalf("wrong session in output: %s", output.String())
	}
}

func TestLateRejectionKeepsNewSession(t *testing.T) {
	old := &session{ready: make(chan struct{})}
	next := &session{ready: make(chan struct{})}
	s := shell{session: old, output: &strings.Builder{}}
	err := s.authenticated("list", func(context.Context, string) (string, error) {
		return "", client.ErrSessionExpired
	})
	if err != nil {
		t.Fatal(err)
	}
	s.session = next
	close(old.ready)
	s.results(true)
	if s.session != next {
		t.Fatal("ответ от предыдущей сессии сбросил новый вход")
	}
}

func TestRejectionDuringInputStopsNextCommand(t *testing.T) {
	current := &session{ready: make(chan struct{})}
	close(current.ready)
	s := shell{session: current, output: &strings.Builder{}}
	rejected := s.start("list")
	rejected.session = current
	rejected.finish("", client.ErrSessionExpired)

	err := s.authenticated("list", func(context.Context, string) (string, error) {
		t.Error("отклонённый токен использован повторно")
		return "", nil
	})
	s.results(true)
	if !errors.Is(err, errLoginRequired) {
		t.Fatalf("следующая команда после отказа сервера: %v", err)
	}
}

func TestCommandWaitingForFailedLoginDoesNotRun(t *testing.T) {
	current := &session{ready: make(chan struct{})}
	s := shell{session: current, output: &strings.Builder{}}
	err := s.authenticated("delete", func(context.Context, string) (string, error) {
		t.Error("команда запустилась после неудачного входа")
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	current.err = errors.New("неверный пароль")
	close(current.ready)
	s.results(true)
	if !s.failed || s.session != nil {
		t.Fatal("клиент оставил неудавшийся вход активным")
	}
}

func TestScriptExitStatusAndBadAddress(t *testing.T) {
	tests := []struct {
		name, address, input string
		code                 int
	}{
		{"exit", "http://localhost", "exit\nunknown\n", 0},
		{"clean EOF", "http://localhost", "help\n", 0},
		{"missing password", "http://localhost", "login\nstudent\n", 1},
		{"line too long", "http://localhost", strings.Repeat("x", bufio.MaxScanTokenSize+1), 1},
		{"unknown command", "http://localhost", "unknown\nexit\n", 1},
		{"bad address", "invalid", "", 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "commands")
			if err := os.WriteFile(file, []byte(tc.input), 0600); err != nil {
				t.Fatal(err)
			}
			input, err := os.Open(file)
			if err != nil {
				t.Fatal(err)
			}
			var output, diagnostics strings.Builder
			code := runClient(tc.address, input, &output, &diagnostics)
			input.Close()
			if code != tc.code {
				t.Errorf("address %q input %q: exit %d, want %d", tc.address, tc.input, code, tc.code)
			}
			if tc.address == "invalid" && diagnostics.Len() == 0 {
				t.Error("missing startup diagnostic")
			}
		})
	}
}

func TestHelpRemainsAvailableWhileTransferRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out strings.Builder
		s := shell{scanner: bufio.NewScanner(strings.NewReader("help\nexit\n")), output: &out}
		transfer := s.start("transfer")
		go s.run()
		synctest.Wait()
		if !strings.Contains(out.String(), "зарегистрироваться") {
			t.Error("передача заблокировала справку")
		}
		transfer.finish("готово", nil)
		synctest.Wait()
		if !strings.Contains(out.String(), "готово") {
			t.Error("при выходе потерян результат передачи")
		}
	})
}

func TestTerminalEOFAtFilePromptEndsSession(t *testing.T) {
	var output strings.Builder
	s := shell{
		scanner: bufio.NewScanner(strings.NewReader("keygen\n")), output: &output, interactive: true,
	}
	s.run()
	text := output.String()
	if !s.failed || !strings.Contains(text, "Путь для нового файла ключа:") ||
		!strings.Contains(text, "ввод завершён") || strings.Count(text, "Команда (help — справка):") != 1 {
		t.Fatalf("unexpected terminal dialogue: %s", text)
	}
}

func TestPasswordRequiresEchoControlInTerminalMode(t *testing.T) {
	input, err := os.CreateTemp(t.TempDir(), "detached-input")
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	var output strings.Builder
	s := shell{input: input, interactive: true, output: &output}
	got, err := s.password()
	if got != "" || err == nil || output.Len() != 0 {
		t.Fatalf("password prompt shown without control over echo: %q, %v", output.String(), err)
	}
}
