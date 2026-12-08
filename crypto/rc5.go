package crypto

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"math/bits"
)

const (
	rc5BlockSize = 8
	rc5KeySize   = 16
	rc5Rounds    = 12

	rc5P uint32 = 0xb7e15163
	rc5Q uint32 = 0x9e3779b9
)

type rc5 struct {
	subkeys [2 * (rc5Rounds + 1)]uint32
}

// NewRC5 constructs an RC5-32/12/16 block cipher with a 16-byte key.
func NewRC5(key []byte) (cipher.Block, error) {
	if len(key) != rc5KeySize {
		return nil, fmt.Errorf("RC5-32/12/16 requires a %d-byte key, got %d", rc5KeySize, len(key))
	}

	var keyWords [rc5KeySize / 4]uint32
	for i := range keyWords {
		keyWords[i] = binary.LittleEndian.Uint32(key[4*i:])
	}

	block := &rc5{}
	block.subkeys[0] = rc5P
	for i := 1; i < len(block.subkeys); i++ {
		block.subkeys[i] = block.subkeys[i-1] + rc5Q
	}

	// Mix the key words into the round subkeys. This configuration
	// has more subkeys than key words, so 3*max(26, 4) is 78.
	var a, b uint32
	for step := 0; step < 3*len(block.subkeys); step++ {
		i := step % len(block.subkeys)
		j := step % len(keyWords)
		a = bits.RotateLeft32(block.subkeys[i]+a+b, 3)
		block.subkeys[i] = a
		sum := a + b
		b = bits.RotateLeft32(keyWords[j]+sum, int(sum&31))
		keyWords[j] = b
	}

	return block, nil
}

func (block *rc5) BlockSize() int {
	return rc5BlockSize
}

func (block *rc5) Encrypt(dst, src []byte) {
	if len(src) < rc5BlockSize || len(dst) < rc5BlockSize {
		panic("RC5: input and output must hold a full block")
	}

	a := binary.LittleEndian.Uint32(src) + block.subkeys[0]
	b := binary.LittleEndian.Uint32(src[4:]) + block.subkeys[1]
	for round := 1; round <= rc5Rounds; round++ {
		a = bits.RotateLeft32(a^b, int(b&31)) + block.subkeys[2*round]
		b = bits.RotateLeft32(b^a, int(a&31)) + block.subkeys[2*round+1]
	}

	binary.LittleEndian.PutUint32(dst, a)
	binary.LittleEndian.PutUint32(dst[4:], b)
}

func (block *rc5) Decrypt(dst, src []byte) {
	if len(src) < rc5BlockSize || len(dst) < rc5BlockSize {
		panic("RC5: input and output must hold a full block")
	}

	a := binary.LittleEndian.Uint32(src)
	b := binary.LittleEndian.Uint32(src[4:])
	for round := rc5Rounds; round >= 1; round-- {
		b = bits.RotateLeft32(b-block.subkeys[2*round+1], -int(a&31)) ^ a
		a = bits.RotateLeft32(a-block.subkeys[2*round], -int(b&31)) ^ b
	}

	binary.LittleEndian.PutUint32(dst, a-block.subkeys[0])
	binary.LittleEndian.PutUint32(dst[4:], b-block.subkeys[1])
}
