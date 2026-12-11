package crypto

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
)

type Algorithm byte

const (
	RC5       Algorithm = 1
	MacGuffin Algorithm = 2
)

const (
	MaxPlaintextSize = 64 * 1024 * 1024
	fileBlockSize    = 8
	fileSaltSize     = 16
	legacyMagic      = "CW18"
	fileMagic        = "CWV2"
	legacyPrefixSize = 5 // magic and algorithm
	filePrefixSize   = 7 // magic, algorithm, mode and padding
	fileLengthOffset = filePrefixSize + fileSaltSize
	legacyHeaderSize = legacyPrefixSize + fileSaltSize
	headerSize       = fileLengthOffset + 8

	// EnvelopeSize is the overhead of the legacy format and the minimum stored size.
	EnvelopeSize         = legacyHeaderSize + sha256.Size
	MaxEncryptedFileSize = MaxPlaintextSize + headerSize + sha256.Size + fileBlockSize
)

type FileOptions struct {
	Algorithm Algorithm
	Mode      Mode
	Padding   Padding
}

// EncryptFile writes the legacy CTR file format without padding.
func EncryptFile(dst io.Writer, src io.Reader, length int64, algorithm Algorithm, key []byte) error {
	if length < 0 || length > MaxPlaintextSize {
		return errors.New("допустимый размер файла — до 64 МиБ")
	}
	var header [legacyHeaderSize]byte
	copy(header[:], legacyMagic)
	header[4] = byte(algorithm)
	rand.Read(header[legacyPrefixSize:])
	return writeEncrypted(dst, src, length, header[:], CTR, key)
}

// EncryptFileWithOptions records the selected mode and padding in the file header.
func EncryptFileWithOptions(dst io.Writer, src io.Reader, length int64, options FileOptions, key []byte) error {
	if length < 0 || length > MaxPlaintextSize {
		return errors.New("допустимый размер файла — до 64 МиБ")
	}
	if !options.Mode.valid() {
		return errors.New("неизвестный режим шифрования")
	}
	count, err := paddingLength(length, options.Mode, options.Padding)
	if err != nil {
		return err
	}

	var header [headerSize]byte
	copy(header[:], fileMagic)
	header[4], header[5], header[6] = byte(options.Algorithm), byte(options.Mode), byte(options.Padding)
	rand.Read(header[filePrefixSize:fileLengthOffset])
	binary.BigEndian.PutUint64(header[fileLengthOffset:], uint64(length))

	if count > 0 {
		src = io.MultiReader(io.LimitReader(src, length), bytes.NewReader(makePadding(options.Padding, count)))
	}
	return writeEncrypted(dst, src, length+int64(count), header[:], options.Mode, key)
}

func writeEncrypted(dst io.Writer, src io.Reader, length int64, header []byte, mode Mode, key []byte) error {
	transform, mac, err := fileTransform(header, mode, key, false)
	if err != nil {
		return err
	}

	if _, err := dst.Write(header); err != nil {
		return err
	}
	mac.Write(header)
	if err := copyTransformed(io.MultiWriter(dst, mac), src, length, transform); err != nil {
		return err
	}
	_, err = dst.Write(mac.Sum(nil))
	return err
}

// DecryptFile writes to a staging stream. Publish it only if authentication succeeds.
func DecryptFile(dst io.Writer, src io.Reader, length int64, key []byte) error {
	if length < EnvelopeSize || length > MaxEncryptedFileSize {
		return errors.New("недопустимый размер зашифрованного файла")
	}
	var headerBuf [headerSize]byte
	if _, err := io.ReadFull(src, headerBuf[:4]); err != nil {
		return err
	}
	header := headerBuf[:]
	magic := string(header[:4])
	switch magic {
	case legacyMagic:
		header = header[:legacyHeaderSize]
	case fileMagic:
	default:
		return errors.New("неизвестный формат зашифрованного файла")
	}
	if _, err := io.ReadFull(src, header[4:]); err != nil {
		return err
	}

	cipherLength := length - int64(len(header)) - sha256.Size
	mode, padding := CTR, NoPadding
	count := 0
	if magic == legacyMagic {
		if cipherLength > MaxPlaintextSize {
			return errors.New("недопустимый размер зашифрованного файла")
		}
	} else {
		mode, padding = Mode(header[5]), Padding(header[6])
		if !mode.valid() {
			return errors.New("неизвестный режим шифрования")
		}
		originalLength := binary.BigEndian.Uint64(header[fileLengthOffset:])
		if originalLength > MaxPlaintextSize {
			return errors.New("недопустимый размер исходного файла в заголовке")
		}
		var err error
		count, err = paddingLength(int64(originalLength), mode, padding)
		if err != nil {
			return err
		}
		if int64(originalLength)+int64(count) != cipherLength {
			return errors.New("размер шифртекста не соответствует заголовку")
		}
	}
	transform, mac, err := fileTransform(header, mode, key, true)
	if err != nil {
		return err
	}
	mac.Write(header)
	input := io.TeeReader(src, mac)
	var lastBlock [fileBlockSize]byte
	tail := lastBlock[:0]
	if count > 0 {
		tail = lastBlock[:]
	}
	if err := copyTransformed(dst, input, cipherLength-int64(len(tail)), transform); err != nil {
		return err
	}
	if _, err := io.ReadFull(input, tail); err != nil {
		return err
	}
	var tag [sha256.Size]byte
	if _, err := io.ReadFull(src, tag[:]); err != nil {
		return err
	}
	if !hmac.Equal(tag[:], mac.Sum(nil)) {
		return errors.New("ключ неверен или зашифрованный файл повреждён")
	}
	if count > 0 {
		transform(tail)
		end := len(tail) - count
		if !validPadding(padding, tail[end:]) {
			return errors.New("повреждена набивка файла")
		}
		if _, err := dst.Write(tail[:end]); err != nil {
			return err
		}
	}
	return nil
}

func copyTransformed(dst io.Writer, src io.Reader, length int64, transform func([]byte)) error {
	buffer := make([]byte, min(64*1024, int(length)))
	for length > 0 {
		chunk := buffer[:min(int64(len(buffer)), length)]
		if _, err := io.ReadFull(src, chunk); err != nil {
			return err
		}
		transform(chunk)
		written, err := dst.Write(chunk)
		if err != nil {
			return err
		}
		if written != len(chunk) {
			return io.ErrShortWrite
		}
		length -= int64(len(chunk))
	}
	return nil
}

func fileTransform(header []byte, mode Mode, key []byte, decrypt bool) (func([]byte), hash.Hash, error) {
	if len(key) != 16 {
		return nil, nil, errors.New("ключ файла должен содержать 16 байт")
	}
	prefixSize := legacyPrefixSize
	keyLength := 48
	if len(header) == headerSize {
		prefixSize = filePrefixSize
		keyLength = 64
	}
	keys, err := hkdf.Key(sha256.New, key, header[prefixSize:prefixSize+fileSaltSize], string(header[:prefixSize]), keyLength)
	if err != nil {
		return nil, nil, err
	}
	defer clear(keys)
	var block cipher.Block
	switch Algorithm(header[4]) {
	case RC5:
		block, err = NewRC5(keys[:16])
	case MacGuffin:
		block, err = NewMacGuffin(keys[:16])
	default:
		return nil, nil, errors.New("неизвестный алгоритм шифрования")
	}
	if err != nil {
		return nil, nil, err
	}
	var iv [fileBlockSize]byte
	var delta uint64
	if len(header) == headerSize {
		copy(iv[:], keys[48:56])
		delta = binary.BigEndian.Uint64(keys[56:64]) | 1
	}
	return modeTransform(block, mode, iv[:], delta, decrypt), hmac.New(sha256.New, keys[16:48]), nil
}
