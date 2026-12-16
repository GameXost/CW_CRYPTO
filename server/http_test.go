package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"testing/iotest"

	"cryp/coursework/internal/protocol"
	"cryp/coursework/server/internal/domain"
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
	data, _ := json.Marshal(protocol.Credentials{Login: name, Password: "tестовый-password"})
	return bytes.NewReader(data)
}

func (api testAPI) login(t *testing.T, name string) string {
	t.Helper()
	response := api.call("POST", "/login", "", credentialsBody(name))
	status(t, response, http.StatusOK)
	var result protocol.LoginResponse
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

func TestFileRoutesRequireAuthentication(t *testing.T) {
	api := openAPI(t, t.TempDir())
	const route = "/file?path=/demo"
	tests := []struct{ method, route string }{
		{"GET", "/files"}, {"GET", route}, {"DELETE", route}, {"PUT", route},
	}

	for _, tc := range tests {
		t.Run(tc.method+" "+tc.route, func(t *testing.T) {
			status(t, api.call(tc.method, tc.route, "", nil), 401)
		})
	}
}

func TestLoginIssuesBearerJWT(t *testing.T) {
	api := openAPI(t, t.TempDir())
	login := strings.Repeat("я", 64)
	token := api.register(t, login)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("ожидался подписанный JWT")
	}
	status(t, api.call("GET", "/files", token, nil), 200)
	unsigned := parts[0] + "." + parts[1] + "."
	status(t, api.call("GET", "/files", unsigned, nil), 401)
	parts[2] = strings.Repeat("A", len(parts[2]))
	status(t, api.call("GET", "/files", strings.Join(parts, "."), nil), 401)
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
	status(t, api.call("GET", route, other, nil), 404)
	status(t, api.call("DELETE", route, other, nil), 404)
	if got := api.call("GET", "/files", other, nil).Body.String(); strings.TrimSpace(got) != "[]" {
		t.Fatalf("wrong user's list: %s", got)
	}

	status(t, api.call("PUT", route, other, strings.NewReader("bob")), 201)
	otherDownload := api.call("GET", route, other, nil)
	status(t, otherDownload, 200)
	if otherDownload.Body.String() != "bob" {
		t.Fatal("второй пользователь получил чужой файл")
	}

	restarted := openAPI(t, dir)
	status(t, restarted.call("GET", "/files", token, nil), 401)
	token = restarted.login(t, "alice")
	list := restarted.call("GET", "/files", token, nil)
	status(t, list, 200)
	var files []protocol.File
	if err := json.Unmarshal(list.Body.Bytes(), &files); err != nil || len(files) != 1 ||
		files[0] != (protocol.File{Path: filename, Size: int64(len(payload))}) {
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

func TestUnknownLoginAndWrongPasswordGiveSameResponse(t *testing.T) {
	api := openAPI(t, t.TempDir())
	const wrong = `{"login":"alice","password":"wrong"}`
	unknownUser := api.call("POST", "/login", "", strings.NewReader(wrong))
	status(t, unknownUser, 401)
	status(t, api.call("POST", "/register", "", credentialsBody("alice")), 201)
	wrongPassword := api.call("POST", "/login", "", strings.NewReader(wrong))
	status(t, wrongPassword, 401)
	if unknownUser.Body.String() != wrongPassword.Body.String() {
		t.Error("ответы различаются для неизвестного логина и неверного пароля")
	}
}

func TestConcurrentRegistration(t *testing.T) {
	api := openAPI(t, t.TempDir())
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- api.call("POST", "/register", "", credentialsBody("alice")).Code }()
	}
	codes := []int{<-results, <-results}
	sort.Ints(codes)
	if codes[0] != 201 || codes[1] != 409 {
		t.Fatalf("competing registrations: %v", codes)
	}
}

func TestEqualPasswordsUseDifferentSalts(t *testing.T) {
	dir := t.TempDir()
	api := openAPI(t, dir)
	status(t, api.call("POST", "/register", "", credentialsBody("alice")), 201)
	status(t, api.call("POST", "/register", "", credentialsBody("bob")), 201)

	readAccount := func(login string) domain.Account {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "accounts", fmt.Sprintf("%x", sha256.Sum256([]byte(login)))))
		if err != nil || bytes.Contains(data, []byte("tестовый-password")) {
			t.Fatalf("account record for %q is missing or exposes the password (%v)", login, err)
		}
		var a domain.Account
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

func TestDuplicateUploadRejectedBeforeCopy(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	const route = "/file?path=/demo"
	status(t, api.call("PUT", route, token, strings.NewReader("first")), 201)

	repeat := strings.NewReader("second")
	status(t, api.call("PUT", route, token, repeat), 409)
	if repeat.Len() != len("second") {
		t.Error("сервер прочитал тело повторной загрузки")
	}
	if got := api.call("GET", route, token, nil).Body.String(); got != "first" {
		t.Errorf("исходный файл изменился: %q", got)
	}
}

func TestUploadsPublishOnlyCompleteFiles(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	const route = "/file?path=/demo"
	body := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF))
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
	filename := filepath.Join(dir, "accounts", fmt.Sprintf("%x", sha256.Sum256([]byte("alice"))))
	if err := os.WriteFile(filename, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	status(t, api.call("POST", "/login", "", credentialsBody("alice")), http.StatusInternalServerError)
}

func TestFilePathAtTheHTTPBoundary(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	for _, method := range []string{"PUT", "GET", "DELETE"} {
		status(t, api.call(method, "/file?path=/a&path=/b", token, nil), 400)
		status(t, api.call(method, "/file?path=relative", token, nil), 400)
	}
}

func TestUploadSizeLimit(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	tests := []struct {
		name, token, path string
		size              int64
		status            int
	}{
		{"expired-session", "expired", "/large", protocol.MaxUploadBytes + 1, 401},
		{"invalid-path", token, "relative", protocol.MaxUploadBytes + 1, 400},
		{"oversized", token, "/large", protocol.MaxUploadBytes + 1, 413},
		{"interrupted at limit", token, "/large", protocol.MaxUploadBytes, 500},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("PUT", "/file?path="+tc.path, iotest.ErrReader(io.ErrUnexpectedEOF))
			req.ContentLength = tc.size
			req.Header.Set("Authorization", "Bearer "+tc.token)
			res := httptest.NewRecorder()
			api.handler.ServeHTTP(res, req)
			status(t, res, tc.status)
			if tc.status == 401 && res.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Fatal("в ответе нет схемы авторизации")
			}
		})
	}
	status(t, api.call("GET", "/file?path=/large", token, nil), 404)
}

func TestHeadReturnsSizeWithoutBody(t *testing.T) {
	api := openAPI(t, t.TempDir())
	token := api.register(t, "alice")
	status(t, api.call("PUT", "/file?path=/test", token, strings.NewReader("1234")), 201)
	head := api.call("HEAD", "/file?path=/test", token, nil)
	status(t, head, 200)
	if head.Header().Get("Content-Length") != "4" || head.Body.Len() != 0 {
		t.Fatalf("HEAD returned length %s and %d body bytes", head.Header().Get("Content-Length"), head.Body.Len())
	}
}
