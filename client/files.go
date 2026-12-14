package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"cryp/coursework/envelope"
	"cryp/coursework/internal/atomicfile"
)

// Upload encrypts the file as it is sent.
func (a *API) Upload(ctx context.Context, token, remote, local, algorithm string, key []byte) error {
	src, err := os.Open(local)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("выберите обычный файл")
	}

	reader, writer := io.Pipe()
	finished := make(chan error)
	go func() {
		err := envelope.Seal(writer, src, algorithm, envelope.ModeCTR, key)
		writer.CloseWithError(err)
		finished <- err
	}()
	resp, requestErr := a.request(ctx, http.MethodPut, fileRoute(remote), token, "application/octet-stream", reader)
	reader.CloseWithError(requestErr)
	sealErr := <-finished
	if requestErr != nil {
		return requestErr
	}
	defer resp.Body.Close()
	return sealErr
}

// Download verifies the file before writing plaintext.
func (a *API) Download(ctx context.Context, token, remote, local string, key []byte) error {
	if _, err := os.Lstat(local); err == nil {
		return fmt.Errorf("файл уже существует: %s", local)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	resp, err := a.request(ctx, http.MethodGet, fileRoute(remote), token, "", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	ciphertext, err := os.CreateTemp("", "coursework-ciphertext-*")
	if err != nil {
		return err
	}
	defer os.Remove(ciphertext.Name())
	defer ciphertext.Close()
	if _, err = io.Copy(ciphertext, resp.Body); err != nil {
		return err
	}
	return atomicfile.WriteNew(local, func(dst io.Writer) error { return envelope.Open(dst, ciphertext, key) })
}
