package store

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"cryp/coursework/server/internal/domain"
)

func checkList(t *testing.T, s *Store, want ...domain.File) {
	t.Helper()
	files, err := s.List("alice")
	if err != nil || files == nil || !slices.Equal(files, want) {
		t.Fatalf("list = %v, %v, ожидалось %v", files, err, want)
	}
}

func putFile(t *testing.T, s *Store, path, data string) domain.File {
	t.Helper()
	if err := s.Put("alice", path, strings.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	return domain.File{Path: path, Size: int64(len(data))}
}

func TestListIndex(t *testing.T) {
	s := newStore(t)
	b := putFile(t, s, "/b", "12")
	checkList(t, s, b)
	index := filepath.Join(s.dir("alice"), indexName)
	before, err := os.Stat(index)
	if err != nil {
		t.Fatal(err)
	}
	checkList(t, s, b)
	if after, err := os.Stat(index); err != nil || !os.SameFile(before, after) {
		t.Fatal("индекс пересоздан без изменений")
	}

	a := putFile(t, s, "/a", "abc")
	checkList(t, s, a, b)
	if err := s.Remove("alice", a.Path); err != nil {
		t.Fatal(err)
	}
	checkList(t, s, b)
}

func TestListRecoversIndex(t *testing.T) {
	s := newStore(t)
	want := putFile(t, s, "/test", "abc")
	index := filepath.Join(s.dir("alice"), indexName)
	checkList(t, s, want)
	if err := os.Remove(index); err != nil {
		t.Fatal(err)
	}
	checkList(t, s, want)
	for _, data := range []string{"[", "[]"} {
		if err := os.WriteFile(index, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		checkList(t, s, want)
		saved, err := os.ReadFile(index)
		var files []domain.File
		if err != nil || json.Unmarshal(saved, &files) != nil || !slices.Equal(files, []domain.File{want}) {
			t.Fatalf("индекс не восстановлен после %q: %q, %v", data, saved, err)
		}
	}
}

func TestListDuringUpload(t *testing.T) {
	s := newStore(t)
	old := putFile(t, s, "/old", "old")
	checkList(t, s, old)
	src, dst := io.Pipe()
	defer dst.Close()
	defer src.Close()
	done := make(chan error, 1)
	go func() { done <- s.Put("alice", "/new", src) }()
	if _, err := io.WriteString(dst, "data"); err != nil {
		t.Fatal(err)
	}

	// пока загрузка не завершилась, можно удалить старый файл и получить пустой список
	removed := make(chan error, 1)
	go func() { removed <- s.Remove("alice", old.Path) }()
	select {
	case err := <-removed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("загрузка заблокировала удаление")
	}
	checkList(t, s)
	dst.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	checkList(t, s, domain.File{Path: "/new", Size: 4})
}
