package store

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"

	"cryp/coursework/internal/atomicfile"
	"cryp/coursework/server/internal/domain"
)

const indexName = ".index.json"

type fileIndex struct {
	mu   sync.Mutex
	hash [sha256.Size]byte
}

func (s *Store) index(dir string) *fileIndex {
	value, _ := s.indexes.LoadOrStore(dir, &fileIndex{})
	return value.(*fileIndex)
}

func (s *Store) invalidate(dir string) {
	index := s.index(dir)
	index.mu.Lock()
	defer index.mu.Unlock()
	index.hash = [sha256.Size]byte{}
	os.Remove(filepath.Join(dir, indexName))
}

func (s *Store) List(login string) ([]domain.File, error) {
	dir := s.dir(login)
	index := s.index(dir)
	index.mu.Lock()
	defer index.mu.Unlock()

	path := filepath.Join(dir, indexName)
	// после перезапуска или изменения индекса сверяемся с самими файлами
	if index.hash != [sha256.Size]byte{} {
		data, err := os.ReadFile(path)
		var files []domain.File
		if err == nil && sha256.Sum256(data) == index.hash && json.Unmarshal(data, &files) == nil {
			return files, nil
		}
	}

	files, err := scanFiles(dir)
	if err != nil {
		return nil, err
	}
	// если индекс не удалось сохранить, список всё равно готов
	data, err := json.Marshal(files)
	if err == nil {
		os.Remove(path)
		err = atomicfile.WriteNew(path, func(dst io.Writer) error {
			_, err := dst.Write(data)
			return err
		})
		if err == nil {
			index.hash = sha256.Sum256(data)
		}
	}
	return files, nil
}
