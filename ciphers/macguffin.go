package ciphers

import "encoding/binary"

type macGuffin struct {
	roundKeys [32][3]uint16
}

func newMacGuffin(key []byte) *macGuffin {
	c := new(macGuffin)
	for offset := 0; offset < len(key); offset += 8 {
		state := macWords(key[offset:])
		for i := range c.roundKeys {
			state = c.encrypt(state)
			for j := range c.roundKeys[i] {
				c.roundKeys[i][j] ^= state[j]
			}
		}
	}
	return c
}

const MacGuffinBlockSize = 8

func (*macGuffin) BlockSize() int { return MacGuffinBlockSize }

func macWords(src []byte) (words [4]uint16) {
	for i := range words {
		words[i] = binary.LittleEndian.Uint16(src[2*i:])
	}
	return words
}

func putMacWords(dst []byte, words [4]uint16) {
	for i, word := range words {
		binary.LittleEndian.PutUint16(dst[2*i:], word)
	}
}

func (c *macGuffin) encrypt(s [4]uint16) [4]uint16 {
	for _, key := range c.roundKeys {
		next := s[0] ^ macRound(s[1]^key[0], s[2]^key[1], s[3]^key[2])
		s = [4]uint16{s[1], s[2], s[3], next}
	}
	return s
}

func (c *macGuffin) Encrypt(dst, src []byte) {
	putMacWords(dst, c.encrypt(macWords(src)))
}

func (c *macGuffin) Decrypt(dst, src []byte) {
	s := macWords(src)
	for i := len(c.roundKeys) - 1; i >= 0; i-- {
		key := c.roundKeys[i]
		prev := s[3] ^ macRound(s[0]^key[0], s[1]^key[1], s[2]^key[2])
		s = [4]uint16{prev, s[0], s[1], s[2]}
	}
	putMacWords(dst, s)
}

// обрабатываем S-блоки попарно через общую таблицу
func macRound(a, b, c uint16) uint16 {
	var result uint16
	for _, group := range macMasks {
		index := a&group.a | b&group.b | c&group.c
		result |= macLookup[index] & group.output
	}
	return result
}

// маски выделяют входные биты и результат пары S-блоков
type inputMasks struct{ a, b, c, output uint16 }

var macMasks = buildMacMasks()
var macLookup = buildMacLookup()

func buildMacMasks() (masks [4]inputMasks) {
	pairs := [4][2]int{{0, 1}, {2, 3}, {4, 6}, {5, 7}}
	for i, pair := range pairs {
		for _, box := range pair {
			p := macInputBits[box]
			masks[i].a |= 1<<p[0] | 1<<p[1]
			masks[i].b |= 1<<p[2] | 1<<p[3]
			masks[i].c |= 1<<p[4] | 1<<p[5]
			masks[i].output |= 3 << (2 * box)
		}
	}
	return masks
}

func buildMacLookup() (lookup [1 << 16]uint16) {
	for value := range lookup {
		for box, positions := range macInputBits {
			var index int
			for bit, position := range positions {
				index |= ((value >> position) & 1) << bit
			}
			lookup[value] |= uint16(macSBoxes[box][index]) << (2 * box)
		}
	}
	return lookup
}

var macInputBits = [8][6]uint8{
	{2, 5, 6, 9, 11, 13}, {1, 4, 7, 10, 8, 14}, {3, 6, 8, 13, 0, 15}, {12, 14, 1, 2, 4, 10},
	{0, 10, 3, 14, 6, 12}, {7, 8, 12, 15, 1, 5}, {9, 15, 5, 11, 2, 7}, {11, 13, 0, 4, 3, 9},
}

var macSBoxes = [8][64]uint8{
	{
		2, 0, 0, 3, 3, 1, 1, 0, 0, 2, 3, 0, 3, 3, 2, 1,
		1, 2, 2, 0, 0, 2, 2, 3, 1, 3, 3, 1, 0, 1, 1, 2,
		0, 3, 1, 2, 2, 2, 2, 0, 3, 0, 0, 3, 0, 1, 3, 1,
		3, 1, 2, 3, 3, 1, 1, 2, 1, 2, 2, 0, 1, 0, 0, 3,
	},
	{
		3, 1, 1, 3, 2, 0, 2, 1, 0, 3, 3, 0, 1, 2, 0, 2,
		3, 2, 1, 0, 0, 1, 3, 2, 2, 0, 0, 3, 1, 3, 2, 1,
		0, 3, 2, 2, 1, 2, 3, 1, 2, 1, 0, 3, 3, 0, 1, 0,
		1, 3, 2, 0, 2, 1, 0, 2, 3, 0, 1, 1, 0, 2, 3, 3,
	},
	{
		2, 3, 0, 1, 3, 0, 2, 3, 0, 1, 1, 0, 3, 0, 1, 2,
		1, 0, 3, 2, 2, 1, 1, 2, 3, 2, 0, 3, 0, 3, 2, 1,
		3, 1, 0, 2, 0, 3, 3, 0, 2, 0, 3, 3, 1, 2, 0, 1,
		3, 0, 1, 3, 0, 2, 2, 1, 1, 3, 2, 1, 2, 0, 1, 2,
	},
	{
		1, 3, 3, 2, 2, 3, 1, 1, 0, 0, 0, 3, 3, 0, 2, 1,
		1, 0, 0, 1, 2, 0, 1, 2, 3, 1, 2, 2, 0, 2, 3, 3,
		2, 1, 0, 3, 3, 0, 0, 0, 2, 2, 3, 1, 1, 3, 3, 2,
		3, 3, 1, 0, 1, 1, 2, 3, 1, 2, 0, 1, 2, 0, 0, 2,
	},
	{
		0, 2, 2, 3, 0, 0, 1, 2, 1, 0, 2, 1, 3, 3, 0, 1,
		2, 1, 1, 0, 1, 3, 3, 2, 3, 1, 0, 3, 2, 2, 3, 0,
		0, 3, 0, 2, 1, 2, 3, 1, 2, 1, 3, 2, 1, 0, 2, 3,
		3, 0, 3, 3, 2, 0, 1, 3, 0, 2, 1, 0, 0, 1, 2, 1,
	},
	{
		2, 2, 1, 3, 2, 0, 3, 0, 3, 1, 0, 2, 0, 3, 2, 1,
		0, 0, 3, 1, 1, 3, 0, 2, 2, 0, 1, 3, 1, 1, 3, 2,
		3, 0, 2, 1, 3, 0, 1, 2, 0, 3, 2, 1, 2, 3, 1, 2,
		1, 3, 0, 2, 0, 1, 2, 1, 1, 0, 3, 0, 3, 2, 0, 3,
	},
	{
		0, 3, 3, 0, 0, 3, 2, 1, 3, 0, 0, 3, 2, 1, 3, 2,
		1, 2, 2, 1, 3, 1, 1, 2, 1, 0, 2, 3, 0, 2, 1, 0,
		1, 0, 0, 3, 3, 3, 3, 2, 2, 1, 1, 0, 1, 2, 2, 1,
		2, 3, 3, 1, 0, 0, 2, 3, 0, 2, 1, 0, 3, 1, 0, 2,
	},
	{
		3, 1, 0, 3, 2, 3, 0, 2, 0, 2, 3, 1, 3, 1, 1, 0,
		2, 2, 3, 1, 1, 0, 2, 3, 1, 0, 0, 2, 2, 3, 1, 0,
		1, 0, 3, 1, 0, 2, 1, 1, 3, 0, 2, 2, 2, 2, 0, 3,
		0, 3, 0, 2, 2, 3, 3, 0, 3, 1, 1, 1, 1, 0, 2, 3,
	},
}
