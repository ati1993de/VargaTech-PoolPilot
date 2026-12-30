package main

import (
	"crypto/sha256"
	"math/big"
	"strings"
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
const base32Alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func base58Check(s string) bool {
	if len(s) < 26 || len(s) > 35 {
		return false
	}
	n := new(big.Int)
	b := big.NewInt(58)
	for _, c := range s {
		i := strings.IndexRune(base58Alphabet, c)
		if i < 0 {
			return false
		}
		n.Mul(n, b)
		n.Add(n, big.NewInt(int64(i)))
	}
	raw := n.Bytes()
	for i := 0; i < len(s) && s[i] == '1'; i++ {
		raw = append([]byte{0}, raw...)
	}
	if len(raw) != 25 || raw[0] != 0 && raw[0] != 5 {
		return false
	}
	h := sha256.Sum256(raw[:21])
	h2 := sha256.Sum256(h[:])
	return string(h2[:4]) == string(raw[21:])
}
func base32Values(s string) ([]byte, bool) {
	v := make([]byte, len(s))
	for i, c := range s {
		n := strings.IndexRune(base32Alphabet, c)
		if n < 0 {
			return nil, false
		}
		v[i] = byte(n)
	}
	return v, true
}
func convertBits(data []byte, from, to uint, pad bool) ([]byte, bool) {
	var acc uint32
	var bits uint
	out := []byte{}
	maxv := uint32(1<<to) - 1
	maxacc := uint32(1<<(from+to-1)) - 1
	for _, v := range data {
		if uint32(v)>>from != 0 {
			return nil, false
		}
		acc = (acc<<from | uint32(v)) & maxacc
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(to-bits))&maxv))
		}
	} else if bits >= from || (acc<<(to-bits))&maxv != 0 {
		return nil, false
	}
	return out, true
}
func bech32Polymod(v []byte) uint32 {
	chk := uint32(1)
	gen := []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	for _, x := range v {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(x)
		for i, g := range gen {
			if top>>i&1 != 0 {
				chk ^= g
			}
		}
	}
	return chk
}
func witnessAddress(s, hrp string) bool {
	if len(s) > 90 || len(s) < 14 || s != strings.ToLower(s) && s != strings.ToUpper(s) {
		return false
	}
	s = strings.ToLower(s)
	sep := strings.LastIndexByte(s, '1')
	if sep < 1 || s[:sep] != hrp {
		return false
	}
	data, ok := base32Values(s[sep+1:])
	if !ok || len(data) < 7 {
		return false
	}
	expanded := []byte{}
	for _, x := range []byte(hrp) {
		expanded = append(expanded, x>>5)
	}
	expanded = append(expanded, 0)
	for _, x := range []byte(hrp) {
		expanded = append(expanded, x&31)
	}
	check := bech32Polymod(append(expanded, data...))
	ver := data[0]
	prog, ok := convertBits(data[1:len(data)-6], 5, 8, false)
	if !ok {
		return false
	}
	if ver == 0 {
		return check == 1 && (len(prog) == 20 || len(prog) == 32)
	}
	return hrp == "bc" && ver == 1 && check == 0x2bc830a3 && len(prog) == 32
}
func cashPolymod(v []byte) uint64 {
	chk := uint64(1)
	gen := []uint64{0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470}
	for _, x := range v {
		top := chk >> 35
		chk = (chk&0x07ffffffff)<<5 ^ uint64(x)
		for i, g := range gen {
			if top>>i&1 != 0 {
				chk ^= g
			}
		}
	}
	return chk ^ 1
}
func cashAddress(s string) bool {
	if len(s) > 110 || s != strings.ToLower(s) && s != strings.ToUpper(s) {
		return false
	}
	s = strings.ToLower(s)
	prefix, body, ok := strings.Cut(s, ":")
	if !ok || prefix != "bitcoincash" || strings.Contains(body, ":") {
		return false
	}
	data, ok := base32Values(body)
	if !ok || len(data) < 9 {
		return false
	}
	expanded := []byte{}
	for _, x := range []byte(prefix) {
		expanded = append(expanded, x&31)
	}
	expanded = append(expanded, 0)
	if cashPolymod(append(expanded, data...)) != 0 {
		return false
	}
	raw, ok := convertBits(data[:len(data)-8], 5, 8, false)
	if !ok || len(raw) != 21 {
		return false
	}
	return raw[0] == 0 || raw[0] == 8
}
func validPayout(coin, s string) bool {
	if s == "" || strings.TrimSpace(s) != s {
		return false
	}
	switch coin {
	case "BTC":
		return base58Check(s) || witnessAddress(s, "bc")
	case "BCH":
		return cashAddress(s)
	case "VMESH":
		return witnessAddress(s, "vm")
	}
	return false
}
