package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"cryp/coursework/client"
	"cryp/coursework/envelope"
)

var fileCommands = map[string]func(*shell) error{
	"list": (*shell).list, "delete": (*shell).remove,
	"put": (*shell).upload, "get": (*shell).download,
}

func (s *shell) dispatch(command string) error {
	switch command {
	case "register", "login":
		return s.credentials(command)
	case "keygen":
		return s.generateKey()
	}
	run, found := fileCommands[command]
	if !found {
		return fmt.Errorf("неизвестная команда %q, список команд — help", command)
	}
	if s.session == nil {
		return errors.New("сначала войдите командой login")
	}
	return run(s)
}

func (s *shell) generateKey() error {
	fields, err := s.fields("Путь для нового файла ключа")
	if err != nil {
		return err
	}
	if err := client.GenerateKey(fields[0], 128); err != nil {
		return err
	}
	fmt.Fprintln(s.output, "Ключ сохранён.")
	return nil
}

func (s *shell) credentials(command string) error {
	fields, err := s.fields("Логин")
	if err != nil {
		return err
	}
	login := fields[0]
	password, err := s.password()
	if err != nil {
		return err
	}
	if password == "" {
		return errors.New("введите пароль")
	}
	ctx := context.Background()
	if command == "register" {
		s.launch(command, func() (string, error) {
			return "Пользователь зарегистрирован.", s.api.Register(ctx, login, password)
		})
		return nil
	}
	current := &session{ready: make(chan struct{})}
	s.session = current
	s.launch(command, func() (string, error) {
		current.token, current.err = s.api.Login(ctx, login, password)
		close(current.ready)
		return "Вход выполнен.", current.err
	})
	return nil
}

func (s *shell) authenticated(command string, action func(context.Context, string) (string, error)) {
	current := s.session
	s.launch(command, func() (string, error) {
		<-current.ready
		if current.err != nil {
			return "", errors.New("вход завершился ошибкой, выполните login повторно")
		}
		return action(context.Background(), current.token)
	})
}

func (s *shell) list() error {
	s.authenticated("list", func(ctx context.Context, token string) (string, error) {
		files, err := s.api.List(ctx, token)
		if err != nil {
			return "", err
		}
		return formatFiles(files), nil
	})
	return nil
}

func formatFiles(files []client.File) string {
	if len(files) == 0 {
		return "Список пуст."
	}
	var out strings.Builder
	for _, f := range files {
		fmt.Fprintf(&out, "\n%q\t%d байт", f.Path, f.Size)
	}
	return out.String()
}

func (s *shell) remove() error {
	fields, err := s.fields("Путь на сервере")
	if err != nil {
		return err
	}
	s.authenticated("delete", func(ctx context.Context, token string) (string, error) {
		return "Файл удалён.", s.api.Delete(ctx, token, fields[0])
	})
	return nil
}

func (s *shell) upload() error {
	fields, err := s.fields("Исходный файл", "Путь на сервере", "Шифр (macguffin или serpent)", "Файл ключа")
	if err != nil {
		return err
	}
	local, remote, algorithm := fields[0], fields[1], strings.ToLower(strings.TrimSpace(fields[2]))
	s.transfer("put", fields[3], func(ctx context.Context, token string, key []byte) (string, error) {
		return "Файл зашифрован и загружен.", s.api.Upload(ctx, token, remote, local, algorithm, envelope.ModeCTR, key)
	})
	return nil
}

func (s *shell) download() error {
	fields, err := s.fields("Путь на сервере", "Путь для нового локального файла", "Файл ключа")
	if err != nil {
		return err
	}
	remote, local := fields[0], fields[1]
	s.transfer("get", fields[2], func(ctx context.Context, token string, key []byte) (string, error) {
		return "Файл скачан и расшифрован.", s.api.Download(ctx, token, remote, local, key)
	})
	return nil
}

func (s *shell) transfer(command, keyPath string, action func(context.Context, string, []byte) (string, error)) {
	s.authenticated(command, func(ctx context.Context, token string) (string, error) {
		key, err := client.ReadKey(keyPath)
		if err != nil {
			return "", err
		}
		return action(ctx, token, key)
	})
}
