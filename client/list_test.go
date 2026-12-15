package client_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"cryp/coursework/server"
)

// замер включает HTTP и разбор ответа клиентом
func BenchmarkList(b *testing.B) {
	dir := b.TempDir()
	handler, err := server.New(filepath.Join(dir, "store"))
	if err != nil {
		b.Fatal(err)
	}
	api := testAPI(b, handler.ServeHTTP)
	token := accountToken(b, api, "demo")
	ctx := b.Context()
	input := filepath.Join(dir, "input")
	if err := os.WriteFile(input, []byte("0123456789abcdef"), 0600); err != nil {
		b.Fatal(err)
	}
	name := func(i int) string { return fmt.Sprintf("/docs/%04d.bin", i) }
	inserted := 0
	for _, count := range []int{10, 100, 1000} {
		for inserted < count {
			err := api.Upload(ctx, token, name(inserted), input, "serpent", "cbc", make([]byte, 16))
			if err != nil {
				b.Fatal(err)
			}
			inserted++
		}
		files, err := api.List(ctx, token)
		if err != nil || len(files) != count {
			b.Fatalf("list returned %d files, want %d: %v", len(files), count, err)
		}
		for i, file := range files {
			if file.Path != name(i) || file.Size != 102 {
				b.Fatalf("unexpected file at %d: %+v", i, file)
			}
		}
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			for b.Loop() {
				files, err := api.List(ctx, token)
				if err != nil || len(files) != count {
					b.Fatalf("list returned %d files, want %d: %v", len(files), count, err)
				}
			}
		})
	}
}
