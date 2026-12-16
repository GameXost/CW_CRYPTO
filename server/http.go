package server

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"

	"cryp/coursework/internal/protocol"
	"cryp/coursework/server/internal/domain"
	"cryp/coursework/server/internal/service"
	"cryp/coursework/server/internal/store"
)

const maxCredentialsBytes = 8 << 10

type FileInfo = protocol.File

type implementation struct {
	service       *service.Service
	passwordSlots chan struct{}
}

func New(dataDir string) (http.Handler, error) {
	disk, err := store.New(dataDir)
	if err != nil {
		return nil, err
	}
	i := &implementation{service: service.New(disk, protocol.MaxUploadBytes), passwordSlots: make(chan struct{}, 4)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", i.withCredentials(i.register))
	mux.HandleFunc("POST /login", i.withCredentials(i.login))
	mux.HandleFunc("GET /files", i.list)
	mux.HandleFunc("PUT /file", i.upload)
	mux.HandleFunc("GET /file", i.download)
	mux.HandleFunc("DELETE /file", i.remove)
	return mux, nil
}

func writeJSON(w http.ResponseWriter, status int, response any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(response)
}

func reject(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, protocol.ErrorResponse{Error: message})
}

func writeError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.Is(err, service.ErrUnauthorized):
		w.Header().Set("WWW-Authenticate", "Bearer")
		reject(w, http.StatusUnauthorized, service.ErrUnauthorized.Error())
	case errors.Is(err, service.ErrInvalidCredentials):
		reject(w, http.StatusUnauthorized, service.ErrInvalidCredentials.Error())
	case errors.Is(err, service.ErrInvalidPath), errors.Is(err, service.ErrMalformedCredentials):
		reject(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, fs.ErrExist):
		reject(w, http.StatusConflict, "already exists")
	case errors.Is(err, fs.ErrNotExist):
		reject(w, http.StatusNotFound, "file not found")
	case errors.Is(err, service.ErrFileTooLarge), errors.As(err, &tooLarge):
		reject(w, http.StatusRequestEntityTooLarge, "request too large")
	default:
		log.Printf("storage error: %v", err)
		reject(w, http.StatusInternalServerError, "storage error")
	}
}

func (i *implementation) withCredentials(next func(http.ResponseWriter, protocol.Credentials)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCredentialsBytes))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				reject(w, http.StatusRequestEntityTooLarge, "credentials too large")
			} else {
				reject(w, http.StatusBadRequest, "cannot read credentials")
			}
			return
		}
		var c protocol.Credentials
		if err := json.Unmarshal(body, &c); err != nil {
			writeError(w, service.ErrMalformedCredentials)
			return
		}
		select {
		case i.passwordSlots <- struct{}{}:
			defer func() { <-i.passwordSlots }()
		default:
			reject(w, http.StatusTooManyRequests, "authentication busy; retry shortly")
			return
		}
		next(w, c)
	}
}

func (i *implementation) register(w http.ResponseWriter, c protocol.Credentials) {
	if err := i.service.Register(c.Login, c.Password); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (i *implementation) login(w http.ResponseWriter, c protocol.Credentials) {
	token, err := i.service.Login(c.Login, c.Password)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.LoginResponse{Token: token})
}

func bearerToken(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return token
}

func filePath(r *http.Request) string {
	paths := r.URL.Query()["path"]
	if len(paths) != 1 {
		return ""
	}
	return paths[0]
}

func (i *implementation) list(w http.ResponseWriter, r *http.Request) {
	files, err := i.service.List(bearerToken(r))
	if err != nil {
		writeError(w, err)
		return
	}
	response := make([]FileInfo, len(files))
	for n, file := range files {
		response[n] = FileInfo(file)
	}
	writeJSON(w, http.StatusOK, response)
}

func (i *implementation) upload(w http.ResponseWriter, r *http.Request) {
	file := domain.File{Path: filePath(r), Size: r.ContentLength}
	body := http.MaxBytesReader(w, r.Body, protocol.MaxUploadBytes)
	if err := i.service.Upload(bearerToken(r), file, body); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (i *implementation) remove(w http.ResponseWriter, r *http.Request) {
	if err := i.service.Delete(bearerToken(r), filePath(r)); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (i *implementation) download(w http.ResponseWriter, r *http.Request) {
	file, err := i.service.Download(bearerToken(r), filePath(r))
	if err != nil {
		writeError(w, err)
		return
	}
	defer file.Body.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(file.Size, 10))
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.CopyN(w, file.Body, file.Size); err != nil && r.Context().Err() == nil {
		log.Printf("file transfer interrupted: %v", err)
	}
}
