package main

import (
	"context"
	"errors"
	"fmt"

	"cryp/coursework/client"
)

type session struct {
	ready chan struct{}
	token string
	err   error
}

type job struct {
	id          int
	name        string
	registering string
	session     *session
	done        chan struct{}
	message     string
	err         error
}

func (s *shell) start(name string) *job {
	s.nextID++
	j := &job{id: s.nextID, name: name, done: make(chan struct{})}
	s.pending = append(s.pending, j)
	fmt.Fprintf(s.output, "[%d] %s запущена\n", j.id, j.name)
	return j
}

func (j *job) finish(message string, err error) {
	j.message, j.err = message, err
	close(j.done)
}

func (s *shell) authenticated(name string, run func(context.Context, string) (string, error)) error {
	s.results(false)
	current := s.session
	if current == nil {
		return errLoginRequired
	}
	j := s.start(name)
	j.session = current
	go func() {
		<-current.ready
		if current.err != nil {
			j.finish("", errors.New("вход завершился ошибкой, выполните login повторно"))
			return
		}
		j.finish(run(context.Background(), current.token))
	}()
	return nil
}

func (s *shell) results(wait bool) {
	pending := s.pending[:0]
	for _, j := range s.pending {
		if wait {
			<-j.done
		} else {
			select {
			case <-j.done:
			default:
				pending = append(pending, j)
				continue
			}
		}
		s.showResult(j)
	}
	clear(s.pending[len(pending):])
	s.pending = pending
}

func (s *shell) showResult(j *job) {
	if j.err == nil {
		fmt.Fprintf(s.output, "[%d] %s: %s\n", j.id, j.name, j.message)
		return
	}
	// запоздалый ответ предыдущей сессии не должен сбросить новый вход
	expired := errors.Is(j.err, client.ErrSessionExpired)
	if j.session != nil && j.session == s.session && (j.session.err != nil || expired) {
		s.session = nil
	}
	err := fmt.Errorf("[%d] %s: %w", j.id, j.name, j.err)
	if expired && s.session == nil {
		err = fmt.Errorf("%w, войдите снова командой login", err)
	}
	s.report(err)
}
