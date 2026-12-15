package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"cryp/coursework/client"
	"cryp/coursework/envelope"
)

var errLoginRequired = errors.New("сначала войдите командой login")

func (s *shell) execute(command string) error {
	switch command {
	case "":
	case "help":
		fmt.Fprintln(s.output, help)
	case "wait":
		s.results(true)
	case "register", "login":
		return s.credentials(command)
	case "keygen", "keygen 128":
		return s.generateKey(128)
	case "keygen 192":
		return s.generateKey(192)
	case "keygen 256":
		return s.generateKey(256)
	case "list":
		return s.authenticated("list", s.list)
	case "put":
		return s.upload()
	case "get":
		return s.download()
	case "delete":
		return s.remove()
	default:
		return errors.New("неизвестная команда, список команд — help")
	}
	return nil
}

func (s *shell) generateKey(bits int) error {
	fields, err := s.fields("Путь для нового файла ключа")
	if err != nil {
		return err
	}
	if err := client.GenerateKey(fields[0], bits); err != nil {
		return err
	}
	fmt.Fprintln(s.output, "Ключ сохранён.")
	return nil
}

func (s *shell) credentials(command string) error {
	if command == "login" {
		s.session = nil
	}
	login, err := s.read("Логин")
	if err != nil {
		return err
	}
	if login == "" {
		// в сценарии следующая строка уже отведена под пароль
		if !s.interactive {
			if _, err := s.scanLine(); err != nil {
				return err
			}
		}
		return errors.New("требуется значение поля «Логин»")
	}
	password, err := s.password()
	if err != nil {
		return err
	}
	if password == "" {
		return errors.New("введите пароль")
	}
	if command == "register" {
		s.register(login, password)
	} else {
		s.login(login, password)
	}
	return nil
}

func (s *shell) register(login, password string) {
	j := s.start("register")
	j.registering = login
	go func() {
		err := s.api.Register(context.Background(), login, password)
		j.finish("Пользователь зарегистрирован.", err)
	}()
}

func (s *shell) login(login, password string) {
	var registrations []<-chan struct{}
	for _, j := range s.pending {
		if j.registering == login {
			registrations = append(registrations, j.done)
		}
	}
	j := s.start("login")
	current := &session{ready: j.done}
	j.session = current
	s.session = current
	go func() {
		for _, done := range registrations {
			<-done
		}
		current.token, current.err = s.api.Login(context.Background(), login, password)
		j.finish("Вход выполнен.", current.err)
	}()
}

func (s *shell) list(ctx context.Context, token string) (string, error) {
	files, err := s.api.List(ctx, token)
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "Список пуст.", nil
	}
	var out strings.Builder
	for _, f := range files {
		fmt.Fprintf(&out, "\n%q\t%d байт", f.Path, f.Size)
	}
	return out.String(), nil
}

func (s *shell) fileFields(labels ...string) ([]string, error) {
	if s.interactive && s.session == nil {
		return nil, errLoginRequired
	}
	return s.fields(labels...)
}

func (s *shell) remove() error {
	fields, err := s.fileFields("Путь на сервере")
	if err != nil {
		return err
	}
	return s.authenticated("delete", func(ctx context.Context, token string) (string, error) {
		return "Файл удалён.", s.api.Delete(ctx, token, fields[0])
	})
}

func (s *shell) upload() error {
	fields, err := s.fileFields("Исходный файл", "Путь на сервере (от /)",
		"Шифр и режим (macguffin или serpent, по умолчанию ctr, пример serpent cbc)",
		"Файл ключа (MacGuffin 128 бит, Serpent 128/192/256 бит)")
	if err != nil {
		return err
	}
	local, remote, keyPath := fields[0], fields[1], fields[3]
	selection := strings.Fields(strings.ToLower(fields[2]))
	if len(selection) < 1 || len(selection) > 2 {
		return errors.New("укажите шифр и при необходимости режим, например serpent cbc")
	}
	algorithm, mode := selection[0], envelope.ModeCTR
	if len(selection) == 2 {
		mode = selection[1]
	}
	return s.authenticated("put", func(ctx context.Context, token string) (string, error) {
		key, err := client.ReadKey(keyPath)
		if err != nil {
			return "", err
		}
		return "Файл зашифрован и загружен.", s.api.Upload(ctx, token, remote, local, algorithm, mode, key)
	})
}

func (s *shell) download() error {
	fields, err := s.fileFields("Путь на сервере", "Путь для нового локального файла", "Файл ключа")
	if err != nil {
		return err
	}
	remote, local, keyPath := fields[0], fields[1], fields[2]
	return s.authenticated("get", func(ctx context.Context, token string) (string, error) {
		key, err := client.ReadKey(keyPath)
		if err != nil {
			return "", err
		}
		return "Файл скачан и расшифрован.", s.api.Download(ctx, token, remote, local, key)
	})
}
