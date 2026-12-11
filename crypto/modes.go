package crypto

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"slices"
)

type Mode byte

const (
	CTR Mode = iota + 1
	CBC
	ECB
	PCBC
	CFB
	OFB
	RandomDelta
)

func (m Mode) valid() bool {
	return m >= CTR && m <= RandomDelta
}

func (m Mode) requiresFullBlocks() bool {
	return m == ECB || m == CBC || m == PCBC
}

// Each transformation keeps its state across chunks. All chunks except the last
// contain whole blocks. The last can be partial in stream modes.
func modeTransform(block cipher.Block, mode Mode, iv []byte, delta uint64, decrypt bool) func([]byte) {
	switch mode {
	case CTR:
		stream := cipher.NewCTR(block, iv)
		return func(data []byte) { stream.XORKeyStream(data, data) }
	case CBC:
		var chain cipher.BlockMode
		if decrypt {
			chain = cipher.NewCBCDecrypter(block, iv)
		} else {
			chain = cipher.NewCBCEncrypter(block, iv)
		}
		return func(data []byte) { chain.CryptBlocks(data, data) }
	case CFB:
		var stream cipher.Stream
		if decrypt {
			stream = cipher.NewCFBDecrypter(block, iv)
		} else {
			stream = cipher.NewCFBEncrypter(block, iv)
		}
		return func(data []byte) { stream.XORKeyStream(data, data) }
	case OFB:
		stream := cipher.NewOFB(block, iv)
		return func(data []byte) { stream.XORKeyStream(data, data) }
	case ECB:
		transform := block.Encrypt
		if decrypt {
			transform = block.Decrypt
		}
		return func(data []byte) {
			for chunk := range slices.Chunk(data, block.BlockSize()) {
				transform(chunk, chunk)
			}
		}
	case PCBC:
		// PCBC feeds back the XOR of the plaintext and ciphertext of the previous block.
		feedback := append([]byte(nil), iv...)
		var original [fileBlockSize]byte
		return func(data []byte) {
			for chunk := range slices.Chunk(data, block.BlockSize()) {
				copy(original[:], chunk)
				if decrypt {
					block.Decrypt(chunk, chunk)
					subtle.XORBytes(chunk, chunk, feedback)
				} else {
					subtle.XORBytes(chunk, chunk, feedback)
					block.Encrypt(chunk, chunk)
				}
				subtle.XORBytes(feedback, original[:], chunk)
			}
		}
	case RandomDelta:
		// Like CTR, but with a per-file odd increment to avoid an early counter cycle.
		counter := binary.BigEndian.Uint64(iv)
		var input, keystream [fileBlockSize]byte
		return func(data []byte) {
			for chunk := range slices.Chunk(data, block.BlockSize()) {
				binary.BigEndian.PutUint64(input[:], counter)
				block.Encrypt(keystream[:], input[:])
				subtle.XORBytes(chunk, chunk, keystream[:])
				counter += delta
			}
		}
	default:
		panic(fmt.Sprintf("unvalidated file mode %d", mode))
	}
}
