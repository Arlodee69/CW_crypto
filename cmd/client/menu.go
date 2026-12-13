package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

const maxJobs = 8

var operations = map[string]string{
	"1": "регистрация", "2": "вход", "3": "список файлов",
	"4": "загрузка", "5": "скачивание", "6": "удаление",
}

type result struct {
	number  int
	choice  string
	token   string
	message string
	err     error
}

// Only the menu changes the active session and prints completed results.
func (c *client) menu() {
	done := make(chan result, maxJobs)
	choices := make(chan string)
	pending, number := 0, 0
	signingIn := false
	finish := func(r result) {
		pending--
		if r.choice == "2" {
			signingIn = false
			if r.err == nil {
				c.token = r.token
			}
		} else if r.token == "" && r.choice != "1" {
			c.token = ""
		}
		if r.err != nil {
			fmt.Printf("[%d] Ошибка. %v\n", r.number, r.err)
		} else {
			fmt.Printf("[%d] %s", r.number, r.message)
		}
	}
	wait := func() {
		if pending > 0 {
			fmt.Printf("Ожидание операций: %d.\n", pending)
		}
		for pending > 0 {
			finish(<-done)
		}
	}
	defer wait()
	for {
		fmt.Print(`
1  Регистрация     2  Вход       3  Список файлов
4  Загрузка        5  Скачивание 6  Удаление
7  Сменить аккаунт 8  Дождаться операций  0  Выход
Выбор: `)
		// Read just the menu choice. Parameter prompts start after this read ends.
		go func() {
			value, err := c.read("", false)
			if err != nil {
				value = "0"
			}
			choices <- strings.TrimSpace(value)
		}()
		var choice string
	choosing:
		for {
			select {
			case r := <-done:
				fmt.Println()
				finish(r)
				fmt.Print("Выбор: ")
			case choice = <-choices:
				break choosing
			}
		}
		switch choice {
		case "0":
			return
		case "8":
			wait()
			continue
		case "7":
			wait()
			c.token = ""
			fmt.Println("Локальный сеанс завершён. Для смены аккаунта выбери «Вход».")
			continue
		case "2":
			wait()
		case "3", "4", "5", "6":
			if signingIn {
				wait()
			}
			if c.token == "" {
				fmt.Println("Сначала выполни вход.")
				continue
			}
		case "1":
		default:
			fmt.Println("Выбери пункт меню от 0 до 8.")
			continue
		}
		if pending >= maxJobs {
			fmt.Println("Заняты все 8 мест. Дождись завершения операции.")
			continue
		}
		run, err := c.prepare(choice)
		if errors.Is(err, errInputEnded) {
			return
		}
		if err != nil {
			fmt.Printf("Ошибка. %v\n", err)
			continue
		}
		if run == nil {
			continue
		}
		if choice == "2" {
			c.token = ""
			signingIn = true
		}
		number++
		pending++
		fmt.Printf("[%d] В фоне: %s.\n", number, operations[choice])
		// Each operation owns its token and output. The HTTP transport is shared.
		worker := &client{server: c.server, http: c.http, token: c.token}
		go func(id int) {
			err := run(worker)
			done <- result{id, choice, worker.token, worker.output.String(), err}
		}(number)
	}
}

// Read all arguments before starting the background operation.
func (c *client) prepare(choice string) (func(*client) error, error) {
	switch choice {
	case "1", "2":
		name, err := c.read("Логин", false)
		if err != nil {
			return nil, err
		}
		password, err := c.read("Пароль", true)
		if err != nil {
			return nil, err
		}
		return func(w *client) error { return w.account(choice == "2", name, password) }, nil
	case "3":
		return (*client).list, nil
	case "4":
		path, err := c.read("Путь к исходному файлу", false)
		if err != nil {
			return nil, err
		}
		path = strings.Trim(strings.TrimSpace(path), "\"")
		options, err := c.readFileOptions()
		if err != nil {
			return nil, err
		}
		key, err := c.readKey()
		if err != nil {
			return nil, err
		}
		return func(w *client) error { return w.upload(path, options, key) }, nil
	case "5":
		id, err := c.readID()
		if err != nil {
			return nil, err
		}
		path, err := c.read("Куда сохранить файл", false)
		if err != nil {
			return nil, err
		}
		path = strings.Trim(strings.TrimSpace(path), "\"")
		if path == "" {
			return nil, errors.New("укажи путь к файлу")
		}
		if _, err := os.Lstat(path); err == nil {
			return nil, errors.New("по этому пути уже есть файл")
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		key, err := c.readKey()
		if err != nil {
			return nil, err
		}
		return func(w *client) error { return w.download(id, path, key) }, nil
	case "6":
		id, err := c.readID()
		if err != nil {
			return nil, err
		}
		confirm, err := c.read("Для удаления введи да", false)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(strings.TrimSpace(confirm), "да") {
			return nil, nil
		}
		return func(w *client) error { return w.delete(id) }, nil
	}
	return nil, errors.New("неизвестная команда")
}
