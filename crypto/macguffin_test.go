package crypto

import (
	"bytes"
	"testing"
)

func TestMacGuffinReferenceVectors(t *testing.T) {
	// Calculated using direct S-box evaluation from Tables 1–3 of the paper.
	vectors := []struct{ key, plain, encrypted string }{
		{"00000000000000000000000000000000", "0000000000000000", "A560AE037FDC2DB4"},
		{"000102030405060708090A0B0C0D0E0F", "0011223344556677", "46BFADB44464E285"},
		{"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "438718F43A614B82"},
	}
	for _, v := range vectors {
		block, err := NewMacGuffin(decodeHex(t, v.key))
		if err != nil {
			t.Fatal(err)
		}
		plain := decodeHex(t, v.plain)
		encrypted := decodeHex(t, v.encrypted)
		result := make([]byte, block.BlockSize())
		block.Encrypt(result, plain)
		if !bytes.Equal(result, encrypted) {
			t.Fatalf("key %s: got %X, want %X", v.key, result, encrypted)
		}
		block.Decrypt(encrypted, encrypted)
		if !bytes.Equal(encrypted, plain) {
			t.Fatalf("key %s: got %X, want %X", v.key, encrypted, plain)
		}
	}
}
