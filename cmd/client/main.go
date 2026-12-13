package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"coursework/crypto"
	"coursework/internal/protocol"
	"github.com/google/uuid"
	"golang.org/x/term"
)

type client struct {
	server string
	http   *http.Client
	input  *bufio.Reader
	token  string
	output strings.Builder
}

var errInputEnded = errors.New("ввод завершён")

func main() {
	addr := flag.String("server", "http://127.0.0.1:8081", "адрес сервера")
	flag.Parse()
	server, err := url.Parse(strings.TrimRight(*addr, "/"))
	if err != nil || server.Hostname() == "" || server.User != nil ||
		server.RawQuery != "" || server.ForceQuery || server.Fragment != "" {
		fmt.Fprintln(os.Stderr, "Укажи адрес сервера.")
		return
	}
	host := strings.ToLower(server.Hostname())
	if server.Scheme != "http" || (host != "localhost" && !net.ParseIP(host).IsLoopback()) {
		fmt.Fprintln(os.Stderr, "Укажи локальный HTTP-адрес, например http://127.0.0.1:8081.")
		return
	}
	c := client{
		server: server.String(),
		http: &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		input: bufio.NewReader(os.Stdin),
	}
	fmt.Println("Сервер", c.server)
	c.menu()
}

func (c *client) account(login bool, name, password string) error {
	route := "/register"
	if login {
		route = "/login"
	}
	body, err := json.Marshal(protocol.Credentials{Login: name, Password: password})
	if err != nil {
		return err
	}
	response, err := c.request(http.MethodPost, route, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if !login {
		fmt.Fprintln(&c.output, "Пользователь зарегистрирован. Выполни вход через меню.")
		return nil
	}
	var session protocol.Session
	if err := json.NewDecoder(response.Body).Decode(&session); err != nil {
		return err
	}
	c.token = session.Token
	fmt.Fprintf(&c.output, "Вход выполнен. Сеанс действует до %s.\n", session.ExpiresAt.Local().Format("02.01 15:04"))
	return nil
}

func (c *client) list() error {
	response, err := c.request(http.MethodGet, "/files", "", nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var files []protocol.StoredFile
	if err := json.NewDecoder(response.Body).Decode(&files); err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Fprintln(&c.output, "Файлов пока нет.")
	}
	for _, file := range files {
		c.printFile(file)
	}
	return nil
}

func (c *client) upload(path string, options crypto.FileOptions, key []byte) error {
	defer clear(key)
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("укажи путь к обычному файлу")
	}

	encrypted, err := os.CreateTemp("", "cwv2-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(encrypted.Name())
	defer encrypted.Close()
	if err := crypto.EncryptFileWithOptions(encrypted, source, info.Size(), options, key); err != nil {
		return err
	}
	if _, err := encrypted.Seek(0, io.SeekStart); err != nil {
		return err
	}
	query := url.Values{"name": {info.Name()}}
	response, err := c.request(http.MethodPost, "/files?"+query.Encode(), "application/octet-stream", encrypted)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var file protocol.StoredFile
	if err := json.NewDecoder(response.Body).Decode(&file); err != nil {
		return err
	}
	fmt.Fprintln(&c.output, "Файл загружен.")
	c.printFile(file)
	return nil
}

func (c *client) download(id, path string, key []byte) error {
	defer clear(key)
	response, err := c.request(http.MethodGet, "/files/"+id, "", nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	const maxLength = crypto.MaxEncryptedFileSize
	if response.ContentLength > maxLength {
		return errors.New("недопустимый размер зашифрованного файла")
	}
	encrypted, err := os.CreateTemp("", "cwv2-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(encrypted.Name())
	defer encrypted.Close()
	length, err := io.Copy(encrypted, io.LimitReader(response.Body, maxLength+1))
	if err != nil {
		return err
	}
	if _, err := encrypted.Seek(0, io.SeekStart); err != nil {
		return err
	}

	draft, err := os.CreateTemp(filepath.Dir(path), ".cwv2-*.part")
	if err != nil {
		return err
	}
	defer os.Remove(draft.Name())
	decryptErr := crypto.DecryptFile(draft, encrypted, length, key)
	closeErr := draft.Close()
	if decryptErr != nil {
		return decryptErr
	}
	if closeErr != nil {
		return closeErr
	}
	// Link publishes the completed file atomically and refuses to replace an existing path.
	if err := os.Link(draft.Name(), path); err != nil {
		return err
	}
	fmt.Fprintln(&c.output, "Файл сохранён.", path)
	return nil
}

func (c *client) delete(id string) error {
	response, err := c.request(http.MethodDelete, "/files/"+id, "", nil)
	if err != nil {
		return err
	}
	response.Body.Close()
	fmt.Fprintln(&c.output, "Файл удалён.")
	return nil
}

func (c *client) request(method, route, format string, body io.Reader) (*http.Response, error) {
	request, err := http.NewRequest(method, c.server+route, body)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	if format != "" {
		request.Header.Set("Content-Type", format)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return response, nil
	}
	defer response.Body.Close()
	text := "сервер отклонил запрос"
	switch response.StatusCode {
	case http.StatusUnauthorized:
		if route != "/login" {
			c.token = ""
		}
		text = "неверные данные входа или истёк сеанс"
	case http.StatusNotFound:
		text = "файл не найден"
	case http.StatusConflict:
		text = "логин уже занят"
	case http.StatusRequestEntityTooLarge:
		text = "файл превышает лимит 64 МиБ"
	}
	if strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
		var details protocol.Error
		if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&details); err == nil && details.Message != "" {
			text = details.Message
		}
	}
	return nil, fmt.Errorf("HTTP %d: %s", response.StatusCode, text)
}

func (c *client) read(prompt string, secret bool) (string, error) {
	if prompt != "" {
		fmt.Print(prompt, ": ")
	}
	fd := int(os.Stdin.Fd())
	if secret && term.IsTerminal(fd) {
		value, err := term.ReadPassword(fd)
		fmt.Println()
		defer clear(value)
		return string(value), err
	}
	value, err := c.input.ReadString('\n')
	if errors.Is(err, io.EOF) {
		if len(value) == 0 {
			return "", errInputEnded
		}
		err = nil
	}
	return strings.TrimRight(value, "\r\n"), err
}

func (c *client) readID() (string, error) {
	value, err := c.read("ID файла из списка", false)
	if err != nil {
		return "", err
	}
	id, err := uuid.Parse(strings.TrimSpace(value))
	if err != nil {
		return "", errors.New("введи ID файла из списка")
	}
	return id.String(), nil
}

func (c *client) readFileOptions() (crypto.FileOptions, error) {
	algorithm, err := c.readChoice("Алгоритм (1 — RC5, 2 — MacGuffin)", int(crypto.RC5), int(crypto.MacGuffin))
	if err != nil {
		return crypto.FileOptions{}, err
	}
	mode, err := c.readChoice("Режим (1 — CTR, 2 — CBC, 3 — ECB, 4 — PCBC, 5 — CFB, 6 — OFB, 7 — Random Delta)",
		int(crypto.CTR), int(crypto.RandomDelta))
	if err != nil {
		return crypto.FileOptions{}, err
	}
	padding, err := c.readChoice("Набивка (0 — без набивки, 1 — PKCS#7, 2 — Zeros, 3 — ANSI X.923, 4 — ISO 10126)",
		int(crypto.NoPadding), int(crypto.ISO10126))
	if err != nil {
		return crypto.FileOptions{}, err
	}
	return crypto.FileOptions{
		Algorithm: crypto.Algorithm(algorithm),
		Mode:      crypto.Mode(mode),
		Padding:   crypto.Padding(padding),
	}, nil
}

func (c *client) readChoice(prompt string, minChoice, maxChoice int) (int, error) {
	value, err := c.read(prompt, false)
	if err != nil {
		return 0, err
	}
	choice, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || choice < minChoice || choice > maxChoice {
		return 0, fmt.Errorf("выбери число от %d до %d", minChoice, maxChoice)
	}
	return choice, nil
}

func (c *client) readKey() ([]byte, error) {
	value, err := c.read("Ключ файла (32 шестнадцатеричные цифры)", true)
	if err != nil {
		return nil, err
	}
	value = strings.TrimSpace(value)
	if len(value) != 32 {
		return nil, errors.New("ключ должен состоять из 32 шестнадцатеричных цифр")
	}
	key, err := hex.DecodeString(value)
	if err != nil {
		return nil, errors.New("ключ должен состоять из 32 шестнадцатеричных цифр")
	}
	return key, nil
}

func (c *client) printFile(file protocol.StoredFile) {
	fmt.Fprintf(&c.output, "%s  %d байт  %s\n", file.ID, file.Size, file.Path)
}
