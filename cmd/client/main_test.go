package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestScriptKeygenHandlesSpacesAndIncompleteCommand(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "мой ключ.hex")
	input := "keygen\n" + keyPath + "\nlogin\nuser\n"
	var output strings.Builder
	s := shell{scanner: bufio.NewScanner(strings.NewReader(input)), output: &output}
	s.run()
	if !s.failed || !strings.Contains(output.String(), "ввод завершён") {
		t.Fatalf("missing incomplete-command error: %s", output.String())
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(key))) != 32 {
		t.Fatal("expected hex-encoded 128-bit key")
	}
}

func TestScriptExitStatusAndBadAddress(t *testing.T) {
	for _, tc := range []struct {
		address, input string
		code           int
	}{
		{"http://127.0.0.1:1", "exit\n", 0},
		{"http://127.0.0.1:1", "unknown\nexit\n", 1},
		{"invalid", "", 1},
	} {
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
	}
}

type helpNotice struct {
	strings.Builder
	shown chan struct{}
}

func (w *helpNotice) Write(p []byte) (int, error) {
	n, err := w.Builder.Write(p)
	if strings.Contains(string(p), "зарегистрироваться") {
		close(w.shown)
	}
	return n, err
}

func TestHelpRemainsAvailableWhileTransferRuns(t *testing.T) {
	output := &helpNotice{shown: make(chan struct{})}
	ready := make(chan struct{})
	close(ready)
	s := shell{scanner: bufio.NewScanner(strings.NewReader("help\nexit\n")), output: output, session: &session{ready: ready}}
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.authenticated("transfer", func(context.Context, string) (string, error) {
			<-release
			return "готово", nil
		}); err != nil {
			t.Error(err)
		}
		s.run()
	}()
	select {
	case <-output.shown:
	case <-time.After(3 * time.Second):
		close(release)
		<-done
		t.Fatal("pending transfer blocked console help")
	}
	close(release)
	<-done
	if !strings.Contains(output.String(), "готово") {
		t.Fatal("exit did not report transfer result")
	}
}

func TestDuplicateKeyGenerationKeepsOriginalAndReportsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.key")
	first, failed := runCommands(nil, "keygen", path, "exit")
	if failed || !strings.Contains(first, "Ключ сохранён.") {
		t.Fatalf("initial creation: %s", first)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	second, failed := runCommands(nil, "keygen", path, "exit")
	if !failed || strings.Contains(second, "Ключ сохранён.") {
		t.Fatalf("duplicate creation: %s", second)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("replaced key: %v", err)
	}
}

func TestCleanEOFAndInputFailureHaveDifferentOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		failed      bool
	}{
		{"end of script", "help\n", false},
		{"unreadable command", strings.Repeat("x", bufio.MaxScanTokenSize+1), true},
		{"commands after exit ignored", "exit\nunknown\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output strings.Builder
			s := shell{scanner: bufio.NewScanner(strings.NewReader(tc.input)), output: &output}
			s.run()
			if s.failed != tc.failed || strings.Contains(output.String(), "Ошибка:") != tc.failed {
				t.Fatalf("failed=%t, output=%s", s.failed, output.String())
			}
		})
	}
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
