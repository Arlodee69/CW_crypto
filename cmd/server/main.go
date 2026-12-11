package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"coursework/internal/protocol"
	_ "modernc.org/sqlite"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8081", "локальный адрес HTTP-сервера")
	data := flag.String("data", "data", "каталог SQLite и файлов")
	flag.Parse()

	host, port, err := net.SplitHostPort(*addr)
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if err != nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("укажи локальный адрес, например 127.0.0.1:8081")
	}
	if err := os.MkdirAll(*data, 0700); err != nil {
		log.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(*data, "accounts.db"))
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	accounts := accountDatabase{db: db}
	if err := accounts.initialize(); err != nil {
		log.Fatal(err)
	}

	files := fileStorage{root: filepath.Join(*data, "files")}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", accounts.register)
	mux.HandleFunc("POST /login", accounts.login)
	mux.HandleFunc("GET /files", accounts.authorize(files.list))
	mux.HandleFunc("POST /files", accounts.authorize(files.upload))
	mux.HandleFunc("GET /files/{id}", accounts.authorize(files.download))
	mux.HandleFunc("DELETE /files/{id}", accounts.authorize(files.delete))

	server := http.Server{
		Addr:              net.JoinHostPort(host, port),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Minute,
		IdleTimeout:       time.Minute,
		Handler:           mux,
	}
	log.Printf("Сервер http://%s", server.Addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("ответ: %v", err)
	}
}

func replyError(w http.ResponseWriter, status int, message string) {
	reply(w, status, protocol.Error{Message: message})
}

func fail(w http.ResponseWriter, err error) {
	log.Printf("запрос: %v", err)
	replyError(w, http.StatusInternalServerError, "внутренняя ошибка сервера")
}
