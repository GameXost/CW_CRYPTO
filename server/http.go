package server

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	maxCredentialsBytes = 8 << 10
	maxUploadBytes      = 1 << 30
)

type api struct {
	accounts      accounts
	sessions      sessions
	files         fileStore
	passwordSlots chan struct{}
}

// New opens the file store and creates the HTTP handler.
func New(dataDir string) (http.Handler, error) {
	accountDir := filepath.Join(dataDir, "accounts")
	if err := os.MkdirAll(accountDir, 0700); err != nil {
		return nil, err
	}
	api := &api{
		accounts:      accounts{dir: accountDir},
		sessions:      sessions{tokens: make(map[[sha256.Size]byte]session)},
		files:         fileStore{root: filepath.Join(dataDir, "files")},
		passwordSlots: make(chan struct{}, 4),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", api.withCredentials(api.register))
	mux.HandleFunc("POST /login", api.withCredentials(api.login))
	mux.HandleFunc("GET /files", api.authorized(api.list))
	mux.HandleFunc("PUT /file", api.file(api.upload))
	mux.HandleFunc("GET /file", api.file(api.download))
	mux.HandleFunc("DELETE /file", api.file(api.remove))
	return mux, nil
}

func writeJSON(w http.ResponseWriter, status int, response any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(response)
}

func reject(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func storageError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.Is(err, fs.ErrExist):
		reject(w, http.StatusConflict, "already exists")
	case errors.Is(err, fs.ErrNotExist):
		reject(w, http.StatusNotFound, "file not found")
	case errors.As(err, &tooLarge):
		reject(w, http.StatusRequestEntityTooLarge, "request too large")
	default:
		log.Printf("storage error: %v", err)
		reject(w, http.StatusInternalServerError, "storage error")
	}
}

func (a *api) withCredentials(next func(http.ResponseWriter, credentials)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxCredentialsBytes)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				reject(w, http.StatusRequestEntityTooLarge, "credentials too large")
			} else {
				reject(w, http.StatusBadRequest, "cannot read credentials")
			}
			return
		}
		var c credentials
		if err := json.Unmarshal(body, &c); err != nil || !c.valid() {
			reject(w, http.StatusBadRequest, "provide a login (up to 128 bytes) and password (up to 1024 bytes)")
			return
		}
		select {
		case a.passwordSlots <- struct{}{}:
			defer func() { <-a.passwordSlots }()
		default:
			reject(w, http.StatusTooManyRequests, "authentication busy; retry shortly")
			return
		}
		next(w, c)
	}
}

func (a *api) register(w http.ResponseWriter, c credentials) {
	if err := a.accounts.register(c); err != nil {
		storageError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (a *api) login(w http.ResponseWriter, c credentials) {
	err := a.accounts.verify(c)
	if errors.Is(err, errInvalidCredentials) {
		reject(w, http.StatusUnauthorized, errInvalidCredentials.Error())
		return
	}
	if err != nil {
		storageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": a.sessions.issue(diskID(c.Login))})
}

func (a *api) authorized(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scheme, token, hasToken := strings.Cut(r.Header.Get("Authorization"), " ")
		if hasToken && strings.EqualFold(scheme, "Bearer") {
			if userID, ok := a.sessions.lookup(token); ok {
				next(w, r, userID)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		reject(w, http.StatusUnauthorized, "valid bearer token required")
	}
}

func (a *api) list(w http.ResponseWriter, _ *http.Request, userID string) {
	files, err := a.files.list(userID)
	if err != nil {
		storageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, files)
}

func (a *api) file(next func(http.ResponseWriter, *http.Request, string, string)) http.HandlerFunc {
	return a.authorized(func(w http.ResponseWriter, r *http.Request, userID string) {
		paths := r.URL.Query()["path"]
		if len(paths) != 1 || !validPath(paths[0]) {
			reject(w, http.StatusBadRequest, "provide one absolute file path such as /docs/file.txt")
			return
		}
		next(w, r, userID, paths[0])
	})
}

func (a *api) upload(w http.ResponseWriter, r *http.Request, userID, name string) {
	if r.ContentLength > maxUploadBytes {
		reject(w, http.StatusRequestEntityTooLarge, "file too large")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	if err := a.files.put(userID, name, r.Body); err != nil {
		storageError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (a *api) remove(w http.ResponseWriter, _ *http.Request, userID, name string) {
	if err := a.files.remove(userID, name); err != nil {
		storageError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) download(w http.ResponseWriter, r *http.Request, userID, name string) {
	f, meta, err := a.files.open(userID, name)
	if err != nil {
		storageError(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.CopyN(w, f, meta.Size); err != nil && r.Context().Err() == nil {
		log.Printf("file transfer interrupted: %v", err)
	}
}
