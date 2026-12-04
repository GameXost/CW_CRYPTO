package main

import (
	"crypto/tls"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type closedListener struct{}

func (closedListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (closedListener) Close() error              { return nil }
func (closedListener) Addr() net.Addr            { return &net.TCPAddr{} }

func TestConfiguredTransport(t *testing.T) {
	opts := options{data: t.TempDir(), addr: "127.0.0.1:8080"}
	server, err := opts.configure()
	if err != nil {
		t.Fatal(err)
	}
	if server.ReadHeaderTimeout != 10*time.Second || server.ReadTimeout != 30*time.Minute || server.WriteTimeout != 30*time.Minute || server.IdleTimeout != 2*time.Minute {
		t.Fatal("configured timeouts no longer allow a long file transfer")
	}
	if err := opts.serve(server, closedListener{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("plain HTTP startup: %v", err)
	}
	opts.cert = filepath.Join(opts.data, "missing.pem")
	opts.key = filepath.Join(opts.data, "missing.key")
	server, err = opts.configure()
	if err != nil {
		t.Fatal(err)
	}
	if server.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("unexpected TLS minimum")
	}
	if err := opts.serve(server, closedListener{}); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("TLS skipped certificate loading: %v", err)
	}
}

func TestStartupReportsConfigurationAndStorageErrors(t *testing.T) {
	dir := t.TempDir()
	for _, opts := range []options{{data: dir, cert: "cert.pem"}, {data: dir, key: "key.pem"}} {
		if err := opts.run(); err == nil || err.Error() != "provide both -tls-cert and -tls-key" {
			t.Fatalf("partial TLS flags: %v", err)
		}
	}
	bad := filepath.Join(dir, "file")
	if err := os.WriteFile(bad, []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (options{data: bad}).configure(); err == nil {
		t.Fatal("storage initialization error lost")
	}
	if err := (options{data: dir, addr: "invalid::listen-address:"}).run(); err == nil {
		t.Fatal("invalid address accepted")
	}
}
