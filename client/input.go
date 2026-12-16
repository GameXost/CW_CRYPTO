package client

import (
	"errors"
	"os"
	"syscall"
)

var errSourceChanged = errors.New("исходный файл изменился во время загрузки, повторите отправку")

type inputFile struct {
	*os.File
	info os.FileInfo
}

func openInput(path string) (*inputFile, error) {
	// без O_NONBLOCK открытие FIFO ждёт писателя ещё до проверки типа файла
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("выберите обычный файл")
	}
	return &inputFile{File: f, info: info}, nil
}

func (f *inputFile) checkSource(unread int64) error {
	after, err := f.Stat()
	if err != nil {
		return err
	}
	if unread != 0 || f.info.Size() != after.Size() || !f.info.ModTime().Equal(after.ModTime()) {
		return errSourceChanged
	}
	return nil
}
