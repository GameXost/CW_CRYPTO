package main

import (
	"context"
	"sync"

	"cryp/coursework/client"
)

type App struct {
	api     *client.API
	address string

	mu      sync.Mutex
	session *session
}

type session struct {
	ctx    context.Context
	cancel context.CancelFunc
	token  string
}

func (a *App) Server() string {
	return a.address
}

func (a *App) Register(login, password string) error {
	return a.api.Register(context.Background(), login, password)
}

func (a *App) Login(login, password string) error {
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{ctx: ctx, cancel: cancel}
	a.setSession(s)

	token, err := a.api.Login(ctx, login, password)
	a.mu.Lock()
	defer a.mu.Unlock()
	// пока ждали ответа, пользователь мог выйти или начать другой вход
	if a.session != s {
		return context.Canceled
	}
	if err != nil {
		cancel()
		a.session = nil
		return err
	}
	s.token = token
	return nil
}

func (a *App) Logout() {
	a.setSession(nil)
}

func (a *App) setSession(s *session) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.session != nil {
		a.session.cancel()
	}
	a.session = s
}

func (a *App) current() (*session, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.session == nil || a.session.token == "" {
		return nil, client.ErrSessionExpired
	}
	return a.session, nil
}

func (a *App) List() ([]client.File, error) {
	s, err := a.current()
	if err != nil {
		return nil, err
	}
	return a.api.List(s.ctx, s.token)
}

func (a *App) Upload(local, remote, algorithm, mode, keyPath string) error {
	s, err := a.current()
	if err != nil {
		return err
	}
	key, err := client.ReadKey(keyPath)
	if err != nil {
		return err
	}
	return a.api.Upload(s.ctx, s.token, remote, local, algorithm, mode, key)
}

func (a *App) Download(remote, local, keyPath string) error {
	s, err := a.current()
	if err != nil {
		return err
	}
	key, err := client.ReadKey(keyPath)
	if err != nil {
		return err
	}
	return a.api.Download(s.ctx, s.token, remote, local, key)
}

func (a *App) Delete(remote string) error {
	s, err := a.current()
	if err != nil {
		return err
	}
	return a.api.Delete(s.ctx, s.token, remote)
}
