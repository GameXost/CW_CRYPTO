package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"cryp/coursework/client"
	"golang.org/x/term"
)

func main() {
	address := flag.String("server", "http://127.0.0.1:8080", "адрес сервера")
	flag.Parse()
	os.Exit(runClient(*address, os.Stdin, os.Stdout, os.Stderr))
}

func runClient(address string, input *os.File, output, diagnostics io.Writer) int {
	api, err := client.New(address)
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 1
	}
	console := shell{
		api: api, scanner: bufio.NewScanner(input), output: output, input: input,
		interactive: term.IsTerminal(int(input.Fd())),
	}
	console.run()
	if console.failed && !console.interactive {
		return 1
	}
	return 0
}

const help = `register  зарегистрироваться
login     войти
keygen    создать локальный ключ на 128 бит для любого шифра
          для Serpent также доступны keygen 192 и keygen 256
put       зашифровать и отправить файл
get       скачать и расшифровать файл
list      показать свои файлы и их размеры
delete    удалить файл с сервера
wait      дождаться фоновых запросов и вывести результаты
help      показать команды
exit      дождаться запросов и выйти

После команды вводите каждое запрошенное поле с новой строки. Пути с пробелами вводятся без кавычек.
В put выберите macguffin или serpent и режим ctr, cbc, pcbc, cfb или ofb. Например, serpent cbc.
По умолчанию используется ctr. Команда get определяет шифр и режим по заголовку файла.
Путь на сервере начинается с /, например /docs/report.pdf. Для get нужен новый локальный файл.
Вход дождётся регистрации того же логина. После put и delete введите wait перед проверкой результата.`

type shell struct {
	api         *client.API
	scanner     *bufio.Scanner
	input       *os.File
	output      io.Writer
	interactive bool
	failed      bool
	session     *session
	pending     []*job
	nextID      int
}

func (s *shell) run() {
	if s.interactive {
		fmt.Fprintln(s.output, help)
	}
	defer s.results(true)
	for {
		s.results(false)
		command, err := s.read("Команда (help — справка)")
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.report(err)
			}
			return
		}
		command = strings.ToLower(strings.Join(strings.Fields(command), " "))
		if command == "exit" {
			return
		}
		if err := s.execute(command); err != nil {
			if errors.Is(err, io.EOF) {
				s.report(errors.New("ввод завершён до последнего аргумента команды"))
				return
			}
			s.report(err)
		}
	}
}

func (s *shell) read(label string) (string, error) {
	if s.interactive {
		fmt.Fprintf(s.output, "%s: ", label)
	}
	return s.scanLine()
}

func (s *shell) scanLine() (string, error) {
	if s.scanner.Scan() {
		return s.scanner.Text(), nil
	}
	if err := s.scanner.Err(); err != nil {
		return "", err
	}
	return "", io.EOF
}

func (s *shell) password() (string, error) {
	if !s.interactive {
		return s.scanLine()
	}
	fd := int(s.input.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	terminal := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{s.input, s.output}, "")
	return terminal.ReadPassword("Пароль: ")
}

func (s *shell) fields(labels ...string) ([]string, error) {
	values := make([]string, len(labels))
	var missing error
	for i, label := range labels {
		value, err := s.read(label)
		if err != nil {
			return nil, err
		}
		if value == "" && missing == nil {
			missing = fmt.Errorf("требуется значение поля «%s»", label)
			if s.interactive {
				return nil, missing
			}
		}
		values[i] = value
	}
	return values, missing
}

func (s *shell) report(err error) {
	s.failed = true
	fmt.Fprintf(s.output, "Ошибка: %v\n", err)
}
