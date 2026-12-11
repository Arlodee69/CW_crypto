package crypto

import (
	"bytes"
	"io"
	"testing"
)

func TestFileFormat(t *testing.T) {
	key := decodeHex(t, "FF000102030405060708090A0B0C0D0E")
	for _, algorithm := range []Algorithm{RC5, MacGuffin} {
		for _, length := range []int{0, 7, 8, 9, 65537} {
			input := make([]byte, length)
			for i := range input {
				input[i] = byte(i % 251)
			}
			var encrypted, restored bytes.Buffer
			if err := EncryptFile(&encrypted, bytes.NewReader(input), int64(length), algorithm, key); err != nil {
				t.Fatal(err)
			}
			data := encrypted.Bytes()
			if len(data) != length+EnvelopeSize {
				t.Fatalf("algorithm %d: unexpected encrypted size", algorithm)
			}
			if err := DecryptFile(&restored, bytes.NewReader(data), int64(len(data)), key); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(input, restored.Bytes()) {
				t.Fatalf("algorithm %d: round trip failed at size %d", algorithm, length)
			}

			if length == 9 {
				if err := DecryptFile(io.Discard, bytes.NewReader(data), int64(len(data)), make([]byte, 16)); err == nil {
					t.Fatal("wrong key was accepted")
				}
				data[legacyHeaderSize] ^= 0x80
				if err := DecryptFile(io.Discard, bytes.NewReader(data), int64(len(data)), key); err == nil {
					t.Fatal("modified ciphertext was accepted")
				}
			}
		}
	}
}

func TestDecryptPreviouslyStoredFile(t *testing.T) {
	// Written by the previous version of EncryptFile, before CWV2 was introduced.
	data := decodeHex(t, "43573138018B62838361FB6F956240AE2D11228966477FFE942379D0F5CDE1AB60B5B25C75D1DA072862131125385C06627864E435F9EDAF018D5E")
	var restored bytes.Buffer
	if err := DecryptFile(&restored, bytes.NewReader(data), int64(len(data)), []byte("0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored.Bytes(), []byte{1, 7, 0, 0, 8, 0}) {
		t.Fatalf("unexpected restored data: %x", restored.Bytes())
	}
}

func TestFileModesAndPadding(t *testing.T) {
	key := []byte("0123456789abcdef")
	for _, algorithm := range []Algorithm{RC5, MacGuffin} {
		for mode := CTR; mode <= RandomDelta; mode++ {
			for padding := NoPadding; padding <= ISO10126; padding++ {
				options := FileOptions{Algorithm: algorithm, Mode: mode, Padding: padding}
				for _, length := range []int{0, 7, 8, 9, 65536, 65545} {
					plain := make([]byte, length)
					for i := 0; i < length-2; i++ {
						plain[i] = byte(i % 251)
					}
					var encrypted, restored bytes.Buffer
					err := EncryptFileWithOptions(&encrypted, bytes.NewReader(plain), int64(length), options, key)
					if padding == NoPadding && (mode == CBC || mode == ECB || mode == PCBC) && length%8 != 0 {
						if err == nil || encrypted.Len() != 0 {
							t.Fatalf("%+v, length %d: accepted nonaligned input", options, length)
						}
						continue
					}
					if err != nil {
						t.Fatalf("%+v, length %d: %v", options, length, err)
					}
					data := encrypted.Bytes()
					if string(data[:4]) != fileMagic || data[4] != byte(algorithm) ||
						data[5] != byte(mode) || data[6] != byte(padding) {
						t.Fatalf("%+v: wrong file header", options)
					}
					if err := DecryptFile(&restored, bytes.NewReader(data), int64(len(data)), key); err != nil {
						t.Fatalf("%+v, length %d: %v", options, length, err)
					}
					if !bytes.Equal(restored.Bytes(), plain) {
						t.Fatalf("%+v, length %d: wrong round-trip data", options, length)
					}
				}
			}
		}
	}
}

func TestNewFileAuthenticatesHeaderAndBody(t *testing.T) {
	var encrypted bytes.Buffer
	key := []byte("0123456789abcdef")
	plain := []byte("file contents\x00")
	options := FileOptions{Algorithm: MacGuffin, Mode: CBC, Padding: PKCS7}
	if err := EncryptFileWithOptions(&encrypted, bytes.NewReader(plain), int64(len(plain)), options, key); err != nil {
		t.Fatal(err)
	}
	if data := encrypted.Bytes(); DecryptFile(io.Discard, bytes.NewReader(data), int64(len(data)), make([]byte, 16)) == nil {
		t.Fatal("wrong key was accepted")
	}
	for _, offset := range []int{5, filePrefixSize, headerSize, encrypted.Len() - 1} {
		data := bytes.Clone(encrypted.Bytes())
		if offset == 5 {
			data[offset] = byte(PCBC)
		} else {
			data[offset] ^= 1
		}
		if err := DecryptFile(io.Discard, bytes.NewReader(data), int64(len(data)), key); err == nil {
			t.Fatalf("tampering at offset %d was accepted", offset)
		}
	}
}
