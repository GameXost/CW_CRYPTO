package server

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http/httptest"
	"strings"
	"testing"

	"cryp/coursework/internal/protocol"
)

type disconnectedResponse struct{ *httptest.ResponseRecorder }

func (disconnectedResponse) Write([]byte) (int, error) { return 0, errors.New("interrupted write") }

func TestMalformedCredentials(t *testing.T) {
	api := openAPI(t, t.TempDir())
	status(t, api.call("POST", "/register", "", strings.NewReader(strings.Repeat("a", maxCredentialsBytes+1))), 413)
	for _, body := range []string{"not JSON", "{}", `{"login":"alice","password":""}`} {
		status(t, api.call("POST", "/register", "", strings.NewReader(body)), 400)
		status(t, api.call("POST", "/login", "", strings.NewReader(body)), 400)
	}
}

func TestTokenRequiresBearerScheme(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	req := httptest.NewRequest("GET", "/files", nil)
	req.Header.Set("Authorization", "Basic "+token)
	res := httptest.NewRecorder()
	api.handler.ServeHTTP(res, req)
	status(t, res, 401)
}

func TestInterruptedUploadAtSizeLimit(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	req := httptest.NewRequest("PUT", "/file?path=/boundary", interruptedReader{})
	req.ContentLength = protocol.MaxUploadBytes
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	api.handler.ServeHTTP(res, req)
	status(t, res, 500)
	status(t, api.call("GET", "/file?path=/boundary", token, nil), 404)
}

func TestDownloadLogsOnlyUnexpectedInterruptions(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	status(t, api.call("PUT", "/file?path=/ok", token, strings.NewReader("hello")), 201)

	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(old) })
	status(t, api.call("GET", "/file?path=/ok", token, nil), 200)
	if logs.Len() != 0 {
		t.Fatalf("successful download logged as interrupted: %s", logs.String())
	}
	req := httptest.NewRequest("GET", "/file?path=/ok", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	api.handler.ServeHTTP(disconnectedResponse{httptest.NewRecorder()}, req)
	if !strings.Contains(logs.String(), "file transfer interrupted") {
		t.Error("write error missing from log")
	}
	logs.Reset()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	api.handler.ServeHTTP(disconnectedResponse{httptest.NewRecorder()}, req.WithContext(cancelled))
	if logs.Len() != 0 {
		t.Fatalf("client cancellation logged as storage problem: %s", logs.String())
	}
}
