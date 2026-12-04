package server

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"cryp/coursework/internal/atomicfile"
)

const maxPathBytes = 4096

type FileInfo struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

func validPath(name string) bool {
	return utf8.ValidString(name) && len(name) <= maxPathBytes &&
		strings.HasPrefix(name, "/") && name != "/" && name == path.Clean(name) &&
		!strings.ContainsRune(name, '\\') && !strings.ContainsFunc(name, unicode.IsControl)
}

func diskID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

type fileStore struct {
	root string
}

func (s fileStore) dir(userID string) string {
	return filepath.Join(s.root, userID)
}

func (s fileStore) put(userID, name string, src io.Reader) error {
	dir := s.dir(userID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return atomicfile.WriteNew(filepath.Join(dir, diskID(name)), func(dst io.Writer) error {
		if _, err := io.WriteString(dst, name+"\n"); err != nil {
			return err
		}
		_, err := io.Copy(dst, src)
		return err
	})
}

func openRecord(filename string) (*os.File, FileInfo, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, FileInfo{}, err
	}
	meta, err := readMetadata(f)
	if err != nil {
		f.Close()
		return nil, FileInfo{}, err
	}
	return f, meta, nil
}

func readMetadata(f *os.File) (FileInfo, error) {
	reader := bufio.NewReaderSize(f, maxPathBytes+1)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return FileInfo{}, fmt.Errorf("read stored path: %w", err)
	}
	name := string(line[:len(line)-1])
	if !validPath(name) || diskID(name) != filepath.Base(f.Name()) {
		return FileInfo{}, errors.New("invalid stored path")
	}
	stat, err := f.Stat()
	if err != nil {
		return FileInfo{}, err
	}
	offset := int64(len(line))
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return FileInfo{}, err
	}
	return FileInfo{Path: name, Size: stat.Size() - offset}, nil
}

func (s fileStore) open(userID, name string) (*os.File, FileInfo, error) {
	return openRecord(filepath.Join(s.dir(userID), diskID(name)))
}

func (s fileStore) list(userID string) ([]FileInfo, error) {
	result := make([]FileInfo, 0)
	dir := s.dir(userID)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		file, meta, err := openRecord(filepath.Join(dir, entry.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		file.Close()
		result = append(result, meta)
	}
	slices.SortFunc(result, func(a, b FileInfo) int { return strings.Compare(a.Path, b.Path) })
	return result, nil
}

func (s fileStore) remove(userID, name string) error {
	return os.Remove(filepath.Join(s.dir(userID), diskID(name)))
}
