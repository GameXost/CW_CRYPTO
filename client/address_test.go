package client_test

import (
	"testing"

	"cryp/coursework/client"
)

func TestServerAddress(t *testing.T) {
	for _, address := range []string{"http://localhost", "http://127.0.0.1:8080", "http://[::1]", "https://files.example"} {
		if _, err := client.New(address); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
	for _, address := range []string{"", "relative", "http://192.0.2.1", "ftp://localhost", "http://localhost:99999",
		"https://user:pass@files.example", "https://files.example#fragment", "https://files.example?token=1", "https://files.example?", "http://localhost:0", "http://[:"} {
		if _, err := client.New(address); err == nil {
			t.Errorf("accepted %q", address)
		}
	}
}
