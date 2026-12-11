package crypto

import (
	"crypto/rand"
	"errors"
)

type Padding byte

const (
	NoPadding Padding = iota
	PKCS7
	Zeros
	ANSIX923
	ISO10126
)

func paddingLength(length int64, mode Mode, padding Padding) (int, error) {
	remainder := int(length % fileBlockSize)
	switch padding {
	case NoPadding:
		if mode.requiresFullBlocks() && remainder != 0 {
			return 0, errors.New("в этом режиме без набивки размер файла должен быть кратен 8 байтам")
		}
		return 0, nil
	case Zeros:
		return (fileBlockSize - remainder) % fileBlockSize, nil
	case PKCS7, ANSIX923, ISO10126:
		return fileBlockSize - remainder, nil
	default:
		return 0, errors.New("неизвестный вид набивки")
	}
}

func makePadding(padding Padding, count int) []byte {
	tail := make([]byte, count)
	switch padding {
	case PKCS7:
		for i := range tail {
			tail[i] = byte(count)
		}
	case ANSIX923:
		tail[count-1] = byte(count)
	case ISO10126:
		rand.Read(tail[:count-1])
		tail[count-1] = byte(count)
	}
	return tail
}

func validPadding(padding Padding, tail []byte) bool {
	for i, value := range tail {
		switch padding {
		case Zeros:
			if value != 0 {
				return false
			}
		case PKCS7:
			if value != byte(len(tail)) {
				return false
			}
		case ANSIX923:
			expected := byte(0)
			if i == len(tail)-1 {
				expected = byte(len(tail))
			}
			if value != expected {
				return false
			}
		case ISO10126:
			if i == len(tail)-1 && value != byte(len(tail)) {
				return false
			}
		}
	}
	return true
}
