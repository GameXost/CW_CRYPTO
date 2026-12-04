package ciphers

import (
	"encoding/binary"
	"math/bits"
)

// serpentState holds a block as four 32-bit bit planes.
type serpentState [4]uint32

type serpent struct {
	keys [33]serpentState
}

var serpentBoxes = [8][16]uint8{
	{3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12},
	{15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4},
	{8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2},
	{0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14},
	{1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13},
	{15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1},
	{7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0},
	{1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6},
}

var serpentInvBoxes = inverseBoxes(serpentBoxes)

func inverseBoxes(forward [8][16]uint8) (inverse [8][16]uint8) {
	for i, box := range forward {
		for x, y := range box {
			inverse[i][y] = uint8(x)
		}
	}
	return inverse
}

func newSerpent(key []byte) *serpent {
	var padded [32]byte
	copy(padded[:], key)
	if len(key) < len(padded) {
		padded[len(key)] = 1
	}
	var pre [8 + 132]uint32
	for i := range 8 {
		pre[i] = binary.LittleEndian.Uint32(padded[i*4:])
	}
	const phi = 0x9e3779b9
	for i := range 132 {
		mixed := pre[i] ^ pre[i+3] ^ pre[i+5] ^ pre[i+7] ^ phi ^ uint32(i)
		pre[i+8] = bits.RotateLeft32(mixed, 11)
	}
	c := new(serpent)
	for i := range c.keys {
		state := serpentState(pre[8+4*i : 12+4*i])
		c.keys[i] = substitute(state, &serpentBoxes[(3-i)&7])
	}
	return c
}

// substitute applies one S-box to 32 lanes in parallel.
func substitute(s serpentState, box *[16]uint8) serpentState {
	low := [4]uint32{^s[0] & ^s[1], s[0] & ^s[1], ^s[0] & s[1], s[0] & s[1]}
	high := [4]uint32{^s[2] & ^s[3], s[2] & ^s[3], ^s[2] & s[3], s[2] & s[3]}
	var lanes [16]uint32
	for input, output := range box {
		lanes[output] = low[input&3] & high[input>>2]
	}
	return serpentState{
		lanes[1] | lanes[3] | lanes[5] | lanes[7] | lanes[9] | lanes[11] | lanes[13] | lanes[15],
		lanes[2] | lanes[3] | lanes[6] | lanes[7] | lanes[10] | lanes[11] | lanes[14] | lanes[15],
		lanes[4] | lanes[5] | lanes[6] | lanes[7] | lanes[12] | lanes[13] | lanes[14] | lanes[15],
		lanes[8] | lanes[9] | lanes[10] | lanes[11] | lanes[12] | lanes[13] | lanes[14] | lanes[15],
	}
}

func linear(s serpentState) serpentState {
	x0, x1, x2, x3 := s[0], s[1], s[2], s[3]
	x0 = bits.RotateLeft32(x0, 13)
	x2 = bits.RotateLeft32(x2, 3)
	x1 ^= x0 ^ x2
	x3 ^= x2 ^ (x0 << 3)
	x1 = bits.RotateLeft32(x1, 1)
	x3 = bits.RotateLeft32(x3, 7)
	x0 ^= x1 ^ x3
	x2 ^= x3 ^ (x1 << 7)
	return serpentState{bits.RotateLeft32(x0, 5), x1, bits.RotateLeft32(x2, 22), x3}
}

func inverseLinear(s serpentState) serpentState {
	x0, x1, x2, x3 := s[0], s[1], s[2], s[3]
	x2 = bits.RotateLeft32(x2, -22)
	x0 = bits.RotateLeft32(x0, -5)
	x2 ^= x3 ^ (x1 << 7)
	x0 ^= x1 ^ x3
	x3 = bits.RotateLeft32(x3, -7)
	x1 = bits.RotateLeft32(x1, -1)
	x3 ^= x2 ^ (x0 << 3)
	x1 ^= x0 ^ x2
	return serpentState{bits.RotateLeft32(x0, -13), x1, bits.RotateLeft32(x2, -3), x3}
}

func (s serpentState) xor(key serpentState) serpentState {
	for i := range s {
		s[i] ^= key[i]
	}
	return s
}

func serpentWords(src []byte) (s serpentState) {
	for i := range s {
		s[i] = binary.LittleEndian.Uint32(src[4*i:])
	}
	return s
}

func (s serpentState) store(dst []byte) {
	for i, word := range s {
		binary.LittleEndian.PutUint32(dst[4*i:], word)
	}
}

func (*serpent) BlockSize() int { return 16 }

func (c *serpent) Encrypt(dst, src []byte) {
	s := serpentWords(src)
	for i := range 32 {
		s = substitute(s.xor(c.keys[i]), &serpentBoxes[i%8])
		if i < 31 {
			s = linear(s)
		}
	}
	s.xor(c.keys[32]).store(dst)
}

func (c *serpent) Decrypt(dst, src []byte) {
	s := serpentWords(src).xor(c.keys[32])
	for i := 31; i >= 0; i-- {
		if i < 31 {
			s = inverseLinear(s)
		}
		s = substitute(s, &serpentInvBoxes[i%8]).xor(c.keys[i])
	}
	s.store(dst)
}
