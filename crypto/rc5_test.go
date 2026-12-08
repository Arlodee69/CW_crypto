package crypto

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
)

func TestRC5ReferenceVectors(t *testing.T) {
	// All five RC5-32/12/16 examples from the appendix of Rivest's paper.
	vectors := []struct {
		key        string
		plaintext  string
		ciphertext string
	}{
		{"00000000000000000000000000000000", "0000000000000000", "21A5DBEE154B8F6D"},
		{"915F4619BE41B2516355A50110A9CE91", "21A5DBEE154B8F6D", "F7C013AC5B2B8952"},
		{"783348E75AEB0F2FD7B169BB8DC16787", "F7C013AC5B2B8952", "2F42B3B70369FC92"},
		{"DC49DB1375A5584F6485B413B5F12BAF", "2F42B3B70369FC92", "65C178B284D197CC"},
		{"5269F149D41BA0152497574D7F153125", "65C178B284D197CC", "EB44E415DA319824"},
	}

	for i, vector := range vectors {
		t.Run(fmt.Sprintf("example_%d", i+1), func(t *testing.T) {
			block, err := NewRC5(decodeHex(t, vector.key))
			if err != nil {
				t.Fatal(err)
			}
			if block.BlockSize() != 8 {
				t.Fatalf("BlockSize() = %d, want 8", block.BlockSize())
			}

			plaintext := decodeHex(t, vector.plaintext)
			ciphertext := decodeHex(t, vector.ciphertext)
			encrypted := make([]byte, block.BlockSize())
			block.Encrypt(encrypted, plaintext)
			if !bytes.Equal(encrypted, ciphertext) {
				t.Fatalf("Encrypt() = %X, want %X", encrypted, ciphertext)
			}

			// Decrypt the reference ciphertext in place.
			block.Decrypt(ciphertext, ciphertext)
			if !bytes.Equal(ciphertext, plaintext) {
				t.Fatalf("Decrypt() = %X, want %X", ciphertext, plaintext)
			}
		})
	}
}

func TestRC5RejectsInvalidKeyLengths(t *testing.T) {
	for _, size := range []int{0, 15, 17} {
		if _, err := NewRC5(make([]byte, size)); err == nil {
			t.Errorf("NewRC5 accepted a %d-byte key", size)
		}
	}
}

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
