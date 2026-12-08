package crypto

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"sync"
)

type macGuffin struct {
	subkeys [32 * 3]uint16
}

// Tables 1 and 3. The bit selectors in every row are a,a,b,b,c,c.
var inputBits = [8][6]int{
	{2, 5, 6, 9, 11, 13}, {1, 4, 7, 10, 8, 14},
	{3, 6, 8, 13, 0, 15}, {12, 14, 1, 2, 4, 10},
	{0, 10, 3, 14, 6, 12}, {7, 8, 12, 15, 1, 5},
	{9, 15, 5, 11, 2, 7}, {11, 13, 0, 4, 3, 9},
}

var sBoxes = [8]string{
	"20033110023033211220022313310112" + "03122220300301313123311212201003",
	"31132021033012023210013220031321" + "03221231210330101320210230110233",
	"23013023011030121032211232030321" + "31020330203312013013022113212012",
	"13322311000330211001201231220233" + "21033000223113323310112312012002",
	"02230012102133012110133231032230" + "03021231213210233033201302100121",
	"22132030310203210031130220131132" + "30213012032123121302012110303203",
	"03300321300321321221311210230210" + "10033332211012212331002302103102",
	"31032302023131102231102310022310" + "10310211302222030302233031111023",
}

var substitutions [1 << 16]uint16
var initSubstitutions sync.Once

// NewMacGuffin constructs the 32-round, 128-bit-key variant from the paper.
func NewMacGuffin(key []byte) (cipher.Block, error) {
	if len(key) != 16 {
		return nil, errors.New("MacGuffin requires a 16-byte key")
	}
	initSubstitutions.Do(func() {
		for index := range substitutions {
			for box, positions := range inputBits {
				var input int
				for bit, position := range positions {
					input |= ((index >> position) & 1) << bit
				}
				substitutions[index] |= uint16(sBoxes[box][input]-'0') << (2 * box)
			}
		}
	})

	block := &macGuffin{}
	var half [8]byte
	// Repeatedly encrypt each key half with the subkeys accumulated so far.
	for offset := 0; offset < len(key); offset += len(half) {
		copy(half[:], key[offset:])
		for i := 0; i < len(block.subkeys); i += 3 {
			block.Encrypt(half[:], half[:])
			for j := range 3 {
				block.subkeys[i+j] ^= binary.LittleEndian.Uint16(half[2*j:])
			}
		}
	}
	return block, nil
}

func (*macGuffin) BlockSize() int { return 8 }

func (block *macGuffin) Encrypt(dst, src []byte) {
	block.transform(dst, src, true)
}

func (block *macGuffin) Decrypt(dst, src []byte) {
	block.transform(dst, src, false)
}

func (block *macGuffin) transform(dst, src []byte, encrypt bool) {
	if len(dst) < 8 || len(src) < 8 {
		panic("MacGuffin: input and output must hold a full block")
	}
	w := binary.LittleEndian.Uint16(src)
	x := binary.LittleEndian.Uint16(src[2:])
	y := binary.LittleEndian.Uint16(src[4:])
	z := binary.LittleEndian.Uint16(src[6:])
	if encrypt {
		for i := 0; i < len(block.subkeys); i += 3 {
			w, x, y, z = x, y, z, w^block.round(x, y, z, i)
		}
	} else {
		for i := len(block.subkeys) - 3; i >= 0; i -= 3 {
			w, x, y, z = z^block.round(w, x, y, i), w, x, y
		}
	}
	binary.LittleEndian.PutUint16(dst, w)
	binary.LittleEndian.PutUint16(dst[2:], x)
	binary.LittleEndian.PutUint16(dst[4:], y)
	binary.LittleEndian.PutUint16(dst[6:], z)
}

func (block *macGuffin) round(a, b, c uint16, i int) uint16 {
	a ^= block.subkeys[i]
	b ^= block.subkeys[i+1]
	c ^= block.subkeys[i+2]
	// Each lookup evaluates two disjoint S-box inputs (section 4).
	return substitutions[a&0x0036|b&0x06C0|c&0x6900]&0x000F |
		substitutions[a&0x5048|b&0x2106|c&0x8411]&0x00F0 |
		substitutions[a&0x8601|b&0x4828|c&0x10C4]&0x3300 |
		substitutions[a&0x2980|b&0x9011|c&0x022A]&0xCC00
}
