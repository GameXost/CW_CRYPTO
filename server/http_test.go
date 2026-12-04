package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type testAPI struct {
	handler http.Handler
}

func openAPI(t *testing.T, dir string) testAPI {
	t.Helper()
	handler, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	return testAPI{handler}
}

func (api testAPI) call(method, route, token string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, route, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response := httptest.NewRecorder()
	api.handler.ServeHTTP(response, req)
	return response
}

func status(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status %d, want %d (%s)", w.Code, want, w.Body.String())
	}
}

func credentialsBody(name string) io.Reader {
	data, _ := json.Marshal(credentials{Login: name, Password: "tестовый-password"})
	return bytes.NewReader(data)
}

func (api testAPI) login(t *testing.T, name string) string {
	t.Helper()
	response := api.call("POST", "/login", "", credentialsBody(name))
	status(t, response, http.StatusOK)
	var result struct{ Token string }
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Token == "" {
		t.Fatalf("token missing (%v)", err)
	}
	return result.Token
}

func (api testAPI) register(t *testing.T, name string) string {
	t.Helper()
	status(t, api.call("POST", "/register", "", credentialsBody(name)), http.StatusCreated)
	return api.login(t, name)
}

func TestFilesBelongToUserAndSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	api := openAPI(t, dir)
	token := api.register(t, "alice")
	other := api.register(t, "bob")
	filename := "/мои файлы/фото 1.jpg"
	route := "/file?path=" + url.QueryEscape(filename)
	payload := []byte{0, 1, 42, 0xff, '\n'}
	status(t, api.call("PUT", route, token, bytes.NewReader(payload)), 201)
	status(t, api.call("PUT", route, token, strings.NewReader("different")), 409)
	for _, tc := range []struct{ method, route string }{
		{"GET", "/files"}, {"GET", route}, {"DELETE", route}, {"PUT", route},
	} {
		status(t, api.call(tc.method, tc.route, "", nil), 401)
	}
	status(t, api.call("GET", route, other, nil), 404)
	status(t, api.call("DELETE", route, other, nil), 404)
	if got := api.call("GET", "/files", other, nil).Body.String(); strings.TrimSpace(got) != "[]" {
		t.Fatalf("wrong user's list: %s", got)
	}

	restarted := openAPI(t, dir)
	status(t, restarted.call("GET", "/files", token, nil), 401)
	token = restarted.login(t, "alice")
	list := restarted.call("GET", "/files", token, nil)
	status(t, list, 200)
	var files []FileInfo
	if err := json.Unmarshal(list.Body.Bytes(), &files); err != nil || len(files) != 1 ||
		files[0] != (FileInfo{Path: filename, Size: int64(len(payload))}) {
		t.Fatalf("unexpected file list %q (%v)", list.Body.String(), err)
	}
	download := restarted.call("GET", route, token, nil)
	status(t, download, 200)
	if !bytes.Equal(download.Body.Bytes(), payload) {
		t.Fatalf("changed ciphertext: %x", download.Body.Bytes())
	}
	status(t, restarted.call("DELETE", route, token, nil), 204)
	status(t, restarted.call("GET", route, token, nil), 404)
}

func TestAccountRecordsAndConcurrentRegistration(t *testing.T) {
	dir := t.TempDir()
	api := openAPI(t, dir)
	status(t, api.call("POST", "/login", "", strings.NewReader(`{"login":"alice","password":"wrong"}`)), 401)
	status(t, api.call("POST", "/register", "", strings.NewReader(strings.Repeat("a", maxCredentialsBytes+1))), 413)
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- api.call("POST", "/register", "", credentialsBody("alice")).Code }()
	}
	codes := []int{<-results, <-results}
	sort.Ints(codes)
	if codes[0] != 201 || codes[1] != 409 {
		t.Fatalf("competing registrations: %v", codes)
	}
	status(t, api.call("POST", "/login", "", strings.NewReader(`{"login":"alice","password":"wrong"}`)), 401)
	status(t, api.call("POST", "/register", "", credentialsBody("bob")), 201)

	readAccount := func(login string) account {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "accounts", diskID(login)))
		if err != nil || bytes.Contains(data, []byte("tестовый-password")) {
			t.Fatalf("account record for %q is missing or exposes the password (%v)", login, err)
		}
		var a account
		if err := json.Unmarshal(data, &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	first, second := readAccount("alice"), readAccount("bob")
	if bytes.Equal(first.Salt, second.Salt) || bytes.Equal(first.Hash, second.Hash) {
		t.Fatal("users with equal passwords need independent salted verifiers")
	}
}

type interruptedReader struct{}

func (interruptedReader) Read([]byte) (int, error) { return 0, errors.New("connection interrupted") }

func TestUploadsPublishOnlyCompleteFiles(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	const route = "/file?path=/demo"
	body := io.MultiReader(strings.NewReader("partial"), interruptedReader{})
	status(t, api.call("PUT", route, token, body), 500)
	status(t, api.call("GET", route, token, nil), 404)

	type result struct {
		code    int
		payload string
	}
	results := make(chan result, 2)
	for _, value := range []string{"first", "second"} {
		go func() {
			results <- result{api.call("PUT", route, token, strings.NewReader(value)).Code, value}
		}()
	}
	first, second := <-results, <-results
	if second.code == 201 {
		first, second = second, first
	}
	if first.code != 201 || second.code != 409 {
		t.Fatalf("competing uploads returned %d and %d", first.code, second.code)
	}
	if got := api.call("GET", route, token, nil).Body.String(); got != first.payload {
		t.Fatalf("published %q, want %q", got, first.payload)
	}
}

func TestIncompleteAccountIsAStorageError(t *testing.T) {
	dir := t.TempDir()
	api := openAPI(t, dir)
	filename := filepath.Join(dir, "accounts", diskID("alice"))
	if err := os.WriteFile(filename, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	status(t, api.call("POST", "/login", "", credentialsBody("alice")), http.StatusInternalServerError)
}

func TestFilePathAndSizeAtTheHTTPBoundary(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	for _, method := range []string{"PUT", "GET", "DELETE"} {
		status(t, api.call(method, "/file?path=/a&path=/b", token, nil), 400)
		status(t, api.call(method, "/file?path=relative", token, nil), 400)
	}
	req := httptest.NewRequest("PUT", "/file?path=/large", nil)
	req.ContentLength = maxUploadBytes + 1
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	api.handler.ServeHTTP(res, req)
	status(t, res, 413)
	status(t, api.call("GET", "/file?path=/large", token, nil), 404)

	status(t, api.call("PUT", "/file?path=/test", token, strings.NewReader("1234")), 201)
	head := api.call("HEAD", "/file?path=/test", token, nil)
	status(t, head, 200)
	if head.Header().Get("Content-Length") != "4" || head.Body.Len() != 0 {
		t.Fatalf("HEAD returned length %s and %d body bytes", head.Header().Get("Content-Length"), head.Body.Len())
	}
}
