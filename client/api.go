package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type API struct {
	base string
	http *http.Client
}

func New(address string) (*API, error) {
	base, err := serverBaseURL(address)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 2 * time.Minute
	return &API{base: base, http: &http.Client{
		Timeout:       30 * time.Minute,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func serverBaseURL(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil {
		return "", err
	}
	if u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("некорректный адрес сервера")
	}
	if err := checkTransport(u); err != nil {
		return "", err
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func checkTransport(u *url.URL) error {
	if port := u.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return errors.New("порт должен быть в диапазоне 1–65535")
		}
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()) {
		return nil
	}
	return errors.New("используйте HTTPS или локальный HTTP-адрес")
}

func (a *API) request(ctx context.Context, method, route, token, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.base+route, body)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp, nil
	}
	defer resp.Body.Close()
	var detail struct{ Error string }
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&detail)
	if detail.Error == "" {
		detail.Error = http.StatusText(resp.StatusCode)
	}
	return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, detail.Error)
}

type credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

func (a *API) credentials(ctx context.Context, route, login, password string) (*http.Response, error) {
	body, err := json.Marshal(credentials{login, password})
	if err != nil {
		return nil, err
	}
	return a.request(ctx, http.MethodPost, route, "", "application/json", bytes.NewReader(body))
}

func (a *API) Register(ctx context.Context, login, password string) error {
	resp, err := a.credentials(ctx, "/register", login, password)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (a *API) Login(ctx context.Context, login, password string) (string, error) {
	resp, err := a.credentials(ctx, "/login", login, password)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var result struct{ Token string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&result); err != nil {
		return "", err
	}
	if result.Token == "" {
		return "", errors.New("сервер вернул пустой токен")
	}
	return result.Token, nil
}

type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

func (a *API) List(ctx context.Context, token string) ([]File, error) {
	resp, err := a.request(ctx, http.MethodGet, "/files", token, "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var files []File
	err = json.NewDecoder(resp.Body).Decode(&files)
	return files, err
}

func fileRoute(path string) string {
	return "/file?" + url.Values{"path": {path}}.Encode()
}

func (a *API) Delete(ctx context.Context, token, path string) error {
	resp, err := a.request(ctx, http.MethodDelete, fileRoute(path), token, "", nil)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
