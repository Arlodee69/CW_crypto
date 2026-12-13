package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"coursework/crypto"
)

// Hold a download open until a second request from the same menu reaches the server.
func TestListWhileDownloading(t *testing.T) {
	started := make(chan struct{})
	listed := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test" {
			t.Error("wrong token")
		}
		if r.URL.Path == "/files" {
			close(listed)
			fmt.Fprint(w, "[]")
			return
		}
		close(started)
		<-release
		options := crypto.FileOptions{Algorithm: crypto.RC5, Mode: crypto.CTR, Padding: crypto.NoPadding}
		if err := crypto.EncryptFileWithOptions(w, strings.NewReader("test"), 4, options, make([]byte, 16)); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	reader, writer := io.Pipe()
	defer writer.Close()
	defer reader.Close()
	c := client{input: bufio.NewReader(reader), http: server.Client(), server: server.URL, token: "test"}
	finished := make(chan struct{})
	go func() { c.menu(); close(finished) }()
	path := filepath.Join(t.TempDir(), "out")
	go func() {
		fmt.Fprintf(writer, "5\n00000000-0000-0000-0000-000000000001\n%s\n%s\n", path, strings.Repeat("0", 32))
		select {
		case <-started:
		case <-finished:
			return
		}
		fmt.Fprint(writer, "3\n0\n")
	}()
	select {
	case <-listed:
	case <-time.After(5 * time.Second):
		t.Error("list request blocked behind download")
	}
	close(release)
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("menu did not exit")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "test" {
		t.Fatalf("download incomplete on exit: %q, %v", data, err)
	}
}

func TestAccountChangeWaitsForRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/files":
			if r.Header.Get("Authorization") != "Bearer first" {
				t.Error("incorrect file session")
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/login":
			if r.Header.Get("Authorization") != "" {
				t.Error("old token sent with login")
			}
			fmt.Fprint(w, `{"token":"second"}`)
		}
	}))
	defer server.Close()
	input := strings.NewReader("3\n7\n2\nuser\nexample-password\n0\n")
	c := client{input: bufio.NewReader(input), http: server.Client(), server: server.URL, token: "first"}
	c.menu()
	if c.token != "second" {
		t.Fatal("new session was lost")
	}
}
