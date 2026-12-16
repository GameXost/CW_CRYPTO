package store

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"cryp/coursework/internal/atomicfile"
	"cryp/coursework/server/internal/domain"
)

func (s *Store) dir(login string) string {
	return filepath.Join(s.files, diskID(login))
}

func (s *Store) Put(login, name string, src io.Reader) error {
	dir := s.dir(login)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	filename := filepath.Join(dir, diskID(name))
	if _, err := os.Lstat(filename); err == nil {
		return fs.ErrExist
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	err := atomicfile.WriteNew(filename, func(dst io.Writer) error {
		if _, err := io.WriteString(dst, name+"\n"); err != nil {
			return err
		}
		_, err := io.Copy(dst, src)
		return err
	})
	if err == nil {
		s.invalidate(dir)
	}
	return err
}

func (s *Store) Open(login, name string) (*domain.OpenedFile, error) {
	f, err := os.Open(filepath.Join(s.dir(login), diskID(name)))
	if err != nil {
		return nil, err
	}
	meta, err := readMetadata(f, bufio.NewReaderSize(f, domain.MaxPathBytes+1))
	if err == nil {
		_, err = f.Seek(int64(len(meta.Path)+1), io.SeekStart)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return &domain.OpenedFile{Body: f, Size: meta.Size}, nil
}

func readMetadata(f *os.File, reader *bufio.Reader) (domain.File, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return domain.File{}, fmt.Errorf("read stored path: %w", err)
	}
	name := string(line[:len(line)-1])
	if !domain.ValidPath(name) || diskID(name) != filepath.Base(f.Name()) {
		return domain.File{}, errors.New("invalid stored path")
	}
	stat, err := f.Stat()
	if err != nil {
		return domain.File{}, err
	}
	return domain.File{Path: name, Size: stat.Size() - int64(len(line))}, nil
}

func scanFiles(dir string) ([]domain.File, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return []domain.File{}, nil
	}
	if err != nil {
		return nil, err
	}
	result := make([]domain.File, 0, len(entries))
	reader := bufio.NewReaderSize(nil, domain.MaxPathBytes+1)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		file, err := os.Open(filepath.Join(dir, entry.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		reader.Reset(file)
		meta, err := readMetadata(file, reader)
		file.Close()
		if err != nil {
			return nil, err
		}
		result = append(result, meta)
	}
	slices.SortFunc(result, func(a, b domain.File) int { return strings.Compare(a.Path, b.Path) })
	return result, nil
}

func (s *Store) Remove(login, name string) error {
	dir := s.dir(login)
	if err := os.Remove(filepath.Join(dir, diskID(name))); err != nil {
		return err
	}
	s.invalidate(dir)
	return nil
}
