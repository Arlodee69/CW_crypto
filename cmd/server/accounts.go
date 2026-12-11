package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"coursework/internal/protocol"
)

type accountDatabase struct {
	db *sql.DB
}

const (
	iterations = 210_000
	saltSize   = 16
	digestSize = 32
)

func (a accountDatabase) initialize() error {
	_, err := a.db.Exec(`
		PRAGMA foreign_keys = ON;
		CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY,
			login TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY NOT NULL,
			user_id INTEGER NOT NULL REFERENCES users(id),
			expires_at INTEGER NOT NULL
		);
	`)
	return err
}

func readCredentials(w http.ResponseWriter, r *http.Request) (protocol.Credentials, bool) {
	var input protocol.Credentials
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF {
		replyError(w, http.StatusBadRequest, "некорректный JSON")
		return input, false
	}
	input.Login = strings.TrimSpace(input.Login)
	return input, true
}

func validCredentials(input protocol.Credentials) bool {
	loginLength := utf8.RuneCountInString(input.Login)
	passwordLength := utf8.RuneCountInString(input.Password)
	return loginLength >= 3 && loginLength <= 40 && strings.IndexFunc(input.Login, unicode.IsControl) < 0 &&
		passwordLength >= 12 && passwordLength <= 128
}

func (a accountDatabase) register(w http.ResponseWriter, r *http.Request) {
	input, ok := readCredentials(w, r)
	if !ok {
		return
	}
	if !validCredentials(input) {
		replyError(w, http.StatusBadRequest, "логин — 3–40 символов без управляющих символов, пароль — 12–128")
		return
	}

	salt := make([]byte, saltSize)
	rand.Read(salt)
	digest, err := pbkdf2.Key(sha512.New, input.Password, salt, iterations, digestSize)
	if err != nil {
		fail(w, err)
		return
	}
	passwordHash := base64.StdEncoding.EncodeToString(append(salt, digest...))
	var id int64
	err = a.db.QueryRowContext(r.Context(), `
		INSERT INTO users (login, password_hash) VALUES (?, ?)
		ON CONFLICT(login) DO NOTHING RETURNING id
	`, input.Login, passwordHash).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		replyError(w, http.StatusConflict, "этот логин уже занят")
	case err != nil:
		fail(w, err)
	default:
		reply(w, http.StatusCreated, struct {
			ID    int64  `json:"id"`
			Login string `json:"login"`
		}{ID: id, Login: input.Login})
	}
}

func (a accountDatabase) login(w http.ResponseWriter, r *http.Request) {
	input, ok := readCredentials(w, r)
	if !ok {
		return
	}
	if !validCredentials(input) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	ctx := r.Context()
	var id int64
	var hash string
	err := a.db.QueryRowContext(ctx, "SELECT id, password_hash FROM users WHERE login = ?", input.Login).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	stored, err := base64.StdEncoding.DecodeString(hash)
	if err != nil || len(stored) != saltSize+digestSize {
		fail(w, errors.New("повреждён хеш пароля в БД"))
		return
	}
	actual, err := pbkdf2.Key(sha512.New, input.Password, stored[:saltSize], iterations, digestSize)
	if err != nil {
		fail(w, err)
		return
	}
	if subtle.ConstantTimeCompare(stored[saltSize:], actual) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	var secret [32]byte
	rand.Read(secret[:])
	token := hex.EncodeToString(secret[:])
	now := time.Now().UTC()
	expires := now.Add(8 * time.Hour)
	if _, err := a.db.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= ?", now.Unix()); err != nil {
		fail(w, err)
		return
	}
	_, err = a.db.ExecContext(ctx, "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
		tokenHash(token), id, expires.Unix())
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, http.StatusOK, protocol.Session{Token: token, ExpiresAt: expires})
}

func (a accountDatabase) authorize(next func(http.ResponseWriter, *http.Request, int64)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var id int64
		const prefix = "Bearer "
		header := r.Header.Get("Authorization")
		if len(header) == len(prefix)+64 && strings.EqualFold(header[:len(prefix)], prefix) {
			err := a.db.QueryRowContext(r.Context(), "SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > ?",
				tokenHash(header[len(prefix):]), time.Now().Unix()).Scan(&id)
			if err == nil {
				next(w, r, id)
				return
			}
			if !errors.Is(err, sql.ErrNoRows) {
				fail(w, err)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
