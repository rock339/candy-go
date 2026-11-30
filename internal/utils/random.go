// SPDX-License-Identifier: GPL-3.0-or-later

package utils

import (
	crand "crypto/rand"
	"encoding/binary"
	"math/rand/v2"
	"strings"
)

// RandomUint32 returns a cryptographically strong random uint32.
func RandomUint32() uint32 {
	var buf [4]byte
	if _, err := crand.Read(buf[:]); err != nil {
		return rand.Uint32()
	}
	return binary.LittleEndian.Uint32(buf[:])
}

// RandomHexString returns length hexadecimal characters.
func RandomHexString(length int) string {
	const digits = "0123456789abcdef"
	var builder strings.Builder
	builder.Grow(length)
	for i := 0; i < length; i++ {
		builder.WriteByte(digits[RandomUint32()%16])
	}
	return builder.String()
}

// RandomInt returns a random integer in [min, max].
func RandomInt(min, max int) int {
	if max <= min {
		return min
	}
	return min + rand.IntN(max-min+1)
}
