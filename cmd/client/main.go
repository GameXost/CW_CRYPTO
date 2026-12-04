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
keygen    создать локальный файл с ключом
put       зашифровать и отправить файл
get       скачать и расшифровать файл
list      показать свои файлы и их размеры
delete    удалить файл с сервера
wait      дождаться фоновых запросов и вывести результаты
help      показать команды
exit      дождаться запросов и выйти

Вводите каждый аргумент на отдельной строке. Пути с пробелами вводятся без кавычек.
Для последовательных операций, например put и get одного файла, используйте wait.`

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

type session struct {
	ready chan struct{}
	token string
	err   error
}

type job struct {
	id      int
	name    string
	done    chan struct{}
	message string
	err     error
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
		if !s.execute(strings.ToLower(strings.TrimSpace(command))) {
			return
		}
	}
}

func (s *shell) execute(command string) bool {
	switch command {
	case "exit":
		return false
	case "":
	case "help":
		fmt.Fprintln(s.output, help)
	case "wait":
		s.results(true)
	default:
		err := s.dispatch(command)
		if errors.Is(err, io.EOF) {
			s.report(errors.New("ввод завершён до последнего аргумента команды"))
			return false
		}
		if err != nil {
			s.report(err)
		}
	}
	return true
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
	for i, label := range labels {
		value, err := s.read(label)
		if err != nil {
			return nil, err
		}
		if value == "" {
			return nil, fmt.Errorf("требуется значение поля «%s»", label)
		}
		values[i] = value
	}
	return values, nil
}

func (s *shell) report(err error) {
	s.failed = true
	fmt.Fprintf(s.output, "Ошибка: %v\n", err)
}

func (s *shell) launch(name string, run func() (string, error)) {
	s.nextID++
	j := &job{id: s.nextID, name: name, done: make(chan struct{})}
	s.pending = append(s.pending, j)
	fmt.Fprintf(s.output, "[%d] %s запущена\n", j.id, j.name)
	go func() {
		j.message, j.err = run()
		close(j.done)
	}()
}

func (s *shell) results(wait bool) {
	pending := s.pending[:0]
	for _, job := range s.pending {
		if wait {
			<-job.done
		} else {
			select {
			case <-job.done:
			default:
				pending = append(pending, job)
				continue
			}
		}
		if job.err != nil {
			s.report(fmt.Errorf("[%d] %s: %w", job.id, job.name, job.err))
		} else {
			fmt.Fprintf(s.output, "[%d] %s: %s\n", job.id, job.name, job.message)
		}
	}
	clear(s.pending[len(pending):])
	s.pending = pending
}
