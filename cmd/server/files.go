package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"coursework/crypto"
	"coursework/internal/protocol"
	"github.com/google/uuid"
)

type fileStorage struct {
	root string
}

const maxStoredSize = crypto.MaxPlaintextSize + crypto.EnvelopeSize

func (s fileStorage) list(w http.ResponseWriter, _ *http.Request, owner int64) {
	files := []protocol.StoredFile{}
	entries, err := os.ReadDir(s.ownerFolder(owner))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fail(w, err)
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || len(name) <= 34 || name[32:34] != "--" {
			continue
		}
		id, err := uuid.Parse(name[:32])
		if err != nil {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue // A concurrent delete removed this file.
		}
		if err != nil {
			fail(w, err)
			return
		}
		files = append(files, describe(owner, id, name[34:], info.Size()))
	}
	slices.SortFunc(files, func(a, b protocol.StoredFile) int { return strings.Compare(a.Name, b.Name) })
	reply(w, http.StatusOK, files)
}

func (s fileStorage) upload(w http.ResponseWriter, r *http.Request, owner int64) {
	name := r.URL.Query().Get("name")
	if strings.TrimSpace(name) == "" || len(name) > 180 || strings.HasSuffix(name, ".") ||
		strings.HasSuffix(name, " ") || strings.ContainsAny(name, "/\\:*?\"<>|") ||
		strings.IndexFunc(name, unicode.IsControl) >= 0 {
		replyError(w, http.StatusBadRequest, "недопустимое имя файла")
		return
	}
	if r.ContentLength > maxStoredSize {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}

	folder := s.ownerFolder(owner)
	if err := os.MkdirAll(folder, 0700); err != nil {
		fail(w, err)
		return
	}
	id, err := uuid.NewRandom()
	if err != nil {
		fail(w, err)
		return
	}
	draft, err := os.CreateTemp(folder, ".upload-*")
	if err != nil {
		fail(w, err)
		return
	}
	defer os.Remove(draft.Name())
	body := http.MaxBytesReader(w, r.Body, maxStoredSize)
	size, copyErr := io.Copy(draft, body)
	closeErr := draft.Close()
	if copyErr != nil {
		var limitError *http.MaxBytesError
		if errors.As(copyErr, &limitError) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else if r.Context().Err() == nil {
			fail(w, copyErr)
		}
		return
	}
	if closeErr != nil {
		fail(w, closeErr)
		return
	}
	if size < crypto.EnvelopeSize {
		replyError(w, http.StatusBadRequest, "зашифрованный файл неполный")
		return
	}
	if r.Context().Err() != nil {
		return
	}
	if err := os.Rename(draft.Name(), filepath.Join(folder, storageName(id, name))); err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Location", "/files/"+id.String())
	reply(w, http.StatusCreated, describe(owner, id, name, size))
}

func (s fileStorage) download(w http.ResponseWriter, r *http.Request, owner int64) {
	path, err := s.find(owner, r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	if path == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, info.Name(), time.Time{}, file)
}

func (s fileStorage) delete(w http.ResponseWriter, r *http.Request, owner int64) {
	path, err := s.find(owner, r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	if path == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			w.WriteHeader(http.StatusNotFound)
		} else {
			fail(w, err)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s fileStorage) find(owner int64, rawID string) (string, error) {
	id, err := uuid.Parse(rawID)
	if err != nil {
		return "", nil
	}
	folder := s.ownerFolder(owner)
	entries, err := os.ReadDir(folder)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	prefix := storageName(id, "")
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), prefix) {
			return filepath.Join(folder, entry.Name()), nil
		}
	}
	return "", nil
}

func (s fileStorage) ownerFolder(owner int64) string {
	return filepath.Join(s.root, strconv.FormatInt(owner, 10))
}

func storageName(id uuid.UUID, name string) string {
	return fmt.Sprintf("%x--%s", id[:], name)
}

func describe(owner int64, id uuid.UUID, name string, size int64) protocol.StoredFile {
	return protocol.StoredFile{
		ID: id.String(), Name: name, Size: size,
		Path: fmt.Sprintf("/files/%d/%s", owner, storageName(id, name)),
	}
}
