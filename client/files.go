package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"cryp/coursework/ciphers"
	"cryp/coursework/envelope"
	"cryp/coursework/internal/atomicfile"
	"cryp/coursework/internal/protocol"
)

func (a *API) Upload(ctx context.Context, token, remote, local, algorithm, mode string, key []byte) error {
	if err := ciphers.CheckKeySize(algorithm, len(key)); err != nil {
		return err
	}
	src, err := openInput(local)
	if err != nil {
		return err
	}
	defer src.Close()
	maxSize, err := envelope.MaxPlaintextSize(algorithm, mode, protocol.MaxUploadBytes)
	if err != nil {
		return err
	}
	if src.info.Size() > maxSize {
		return fmt.Errorf("слишком большой файл для %s %s: максимум %d байт", algorithm, mode, maxSize)
	}

	reader, writer := io.Pipe()
	finished := make(chan error)
	go func() {
		input := &io.LimitedReader{R: src, N: src.info.Size()}
		err := envelope.Seal(writer, input, algorithm, mode, key)
		if err == nil {
			err = src.checkSource(input.N)
		}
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

var errDownloadTooLarge = errors.New("размер файла на сервере превышает 1 ГиБ")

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
	if resp.ContentLength > protocol.MaxUploadBytes {
		return errDownloadTooLarge
	}
	ciphertext, err := os.CreateTemp("", "coursework-ciphertext-*")
	if err != nil {
		return err
	}
	defer os.Remove(ciphertext.Name())
	defer ciphertext.Close()
	n, err := io.Copy(ciphertext, io.LimitReader(resp.Body, protocol.MaxUploadBytes+1))
	if err != nil {
		return err
	}
	if n > protocol.MaxUploadBytes {
		return errDownloadTooLarge
	}
	return atomicfile.WriteNew(local, func(dst io.Writer) error {
		return envelope.Open(dst, ciphertext, key)
	})
}
