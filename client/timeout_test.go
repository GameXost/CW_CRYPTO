package client

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

func TestStalledServerHasBoundedWait(t *testing.T) {
	tests := []struct {
		name     string
		response string
		wait     time.Duration
	}{
		{"before headers", "", 2 * time.Minute},
		{"in response body", "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n", time.Hour},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := localAPI(t)
				tr := api.http.Transport.(*http.Transport)
				tr.Proxy = nil
				tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
					out, in := net.Pipe()
					go stallResponse(in, tc.response)
					return out, nil
				}
				defer tr.CloseIdleConnections()
				ctx, cancel := context.WithTimeout(t.Context(), time.Hour+time.Minute)
				defer cancel()
				start := time.Now()
				_, err := api.Login(ctx, "alice", "password")
				var timedOut net.Error
				if !errors.As(err, &timedOut) || !timedOut.Timeout() || time.Since(start) != tc.wait {
					t.Fatalf("stalled request took %s, error %v; want %s", time.Since(start), err, tc.wait)
				}
			})
		})
	}
}

func stallResponse(conn net.Conn, headers string) {
	defer conn.Close()
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, req.Body)
	req.Body.Close()
	if headers != "" {
		_, _ = io.WriteString(conn, headers)
	}
	_, _ = io.Copy(io.Discard, conn)
}
