package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"time"

	"cryp/coursework/internal/protocol"
	"cryp/coursework/server"
)

type options struct {
	addr, data, cert, key string
}

func main() {
	var opts options
	flag.StringVar(&opts.addr, "addr", "127.0.0.1:8080", "listen address")
	flag.StringVar(&opts.data, "data", "./coursework-data", "private directory for accounts and encrypted files")
	flag.StringVar(&opts.cert, "tls-cert", "", "TLS certificate chain in PEM format")
	flag.StringVar(&opts.key, "tls-key", "", "private key for the TLS certificate")
	flag.Parse()
	log.Fatal(opts.run())
}

func (opts options) configure() (*http.Server, error) {
	if (opts.cert == "") != (opts.key == "") {
		return nil, errors.New("provide both -tls-cert and -tls-key")
	}
	handler, err := server.New(opts.data)
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Addr:              opts.addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       protocol.TransferTimeout,
		WriteTimeout:      protocol.TransferTimeout,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}, nil
}

func (opts options) run() error {
	srv, err := opts.configure()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	return opts.serve(srv, listener)
}

func (opts options) serve(srv *http.Server, listener net.Listener) error {
	if opts.cert != "" {
		log.Printf("HTTPS file server on %s", srv.Addr)
		return srv.ServeTLS(listener, opts.cert, opts.key)
	}
	log.Printf("HTTP file server on %s", srv.Addr)
	return srv.Serve(listener)
}
