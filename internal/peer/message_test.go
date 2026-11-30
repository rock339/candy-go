// SPDX-License-Identifier: GPL-3.0-or-later

package peer

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/rock339/candy-go/internal/core"
)

func TestDeriveKey(t *testing.T) {
	// The original C++ client hashes the password followed by the tunnel
	// address in reversed byte order.
	ip := core.MustIP4("192.168.1.2")
	key := deriveKey("pw", ip)
	h := sha256.New()
	h.Write([]byte("pw"))
	h.Write([]byte{0x02, 0x01, 0xa8, 0xc0})
	if !bytes.Equal(key[:], h.Sum(nil)) {
		t.Fatal("key derivation mismatch")
	}
}

func TestStunRequest(t *testing.T) {
	request := newStunRequest()
	if len(request) != 28 {
		t.Fatalf("length = %d", len(request))
	}
	if !bytes.Equal(request[0:4], []byte{0x00, 0x01, 0x00, 0x08}) {
		t.Fatal("unexpected header")
	}
	if !bytes.Equal(request[4:8], []byte{0x21, 0x12, 0xa4, 0x42}) {
		t.Fatal("unexpected cookie")
	}
}

func TestParseStunResponseXorMapped(t *testing.T) {
	mappedIP := core.MustIP4("203.0.113.7")
	mappedPort := uint16(12345)

	buffer := make([]byte, 20)
	binary.BigEndian.PutUint16(buffer[0:2], 0x0101)
	binary.BigEndian.PutUint16(buffer[2:4], 12) // attribute total length
	binary.BigEndian.PutUint32(buffer[4:8], 0x2112a442)

	attr := make([]byte, 12)
	binary.BigEndian.PutUint16(attr[0:2], 0x0020)
	binary.BigEndian.PutUint16(attr[2:4], 8)
	attr[5] = 0x01 // IPv4
	binary.BigEndian.PutUint16(attr[6:8], mappedPort^0x2112)
	xorIP := mappedIP
	xorIP[0] ^= 0x21
	xorIP[1] ^= 0x12
	xorIP[2] ^= 0xa4
	xorIP[3] ^= 0x42
	copy(attr[8:12], xorIP[:])
	buffer = append(buffer, attr...)

	ip, port, ok := parseStunResponse(buffer)
	if !ok {
		t.Fatal("parse failed")
	}
	if ip != mappedIP || port != mappedPort {
		t.Fatalf("got %s:%d", ip.String(), port)
	}
}

func TestParseStunResponseMapped(t *testing.T) {
	mappedIP := core.MustIP4("198.51.100.23")
	mappedPort := uint16(65000)

	buffer := make([]byte, 20)
	binary.BigEndian.PutUint16(buffer[0:2], 0x0101)
	binary.BigEndian.PutUint16(buffer[2:4], 12)
	attr := make([]byte, 12)
	binary.BigEndian.PutUint16(attr[0:2], 0x0001)
	binary.BigEndian.PutUint16(attr[2:4], 8)
	attr[5] = 0x01
	binary.BigEndian.PutUint16(attr[6:8], mappedPort)
	copy(attr[8:12], mappedIP[:])
	buffer = append(buffer, attr...)

	ip, port, ok := parseStunResponse(buffer)
	if !ok {
		t.Fatal("parse failed")
	}
	if ip != mappedIP || port != mappedPort {
		t.Fatalf("got %s:%d", ip.String(), port)
	}
}

func TestParseStunResponseIPv6Ignored(t *testing.T) {
	buffer := make([]byte, 20)
	binary.BigEndian.PutUint16(buffer[0:2], 0x0101)
	binary.BigEndian.PutUint16(buffer[2:4], 12)
	attr := make([]byte, 12)
	binary.BigEndian.PutUint16(attr[0:2], 0x0020)
	binary.BigEndian.PutUint16(attr[2:4], 8)
	attr[5] = 0x02 // IPv6 family, unsupported
	buffer = append(buffer, attr...)

	if _, _, ok := parseStunResponse(buffer); ok {
		t.Fatal("IPv6 mapped address should be ignored")
	}
}

func TestDelayEncoding(t *testing.T) {
	src := core.MustIP4("10.0.0.1")
	dst := core.MustIP4("10.0.0.2")
	message := newDelay(src, dst, 123456)
	parsed, ok := parseDelay(message)
	if !ok {
		t.Fatal("parse failed")
	}
	if parsed.src != src || parsed.dst != dst || parsed.timestamp != 123456 {
		t.Fatalf("unexpected delay: %+v", parsed)
	}
}

func TestRouteEncoding(t *testing.T) {
	dst := core.MustIP4("10.0.0.9")
	next := core.MustIP4("10.0.0.1")
	message := newRoute(dst, next, 50, 5)
	parsed, ok := parseRoute(message)
	if !ok {
		t.Fatal("parse failed")
	}
	if parsed.dst != dst || parsed.next != next {
		t.Fatalf("unexpected route: %+v", parsed)
	}
	if parsed.rtt != 55 {
		t.Fatalf("rtt = %d", parsed.rtt)
	}
}

func TestForwardEncoding(t *testing.T) {
	packet := make([]byte, core.IPv4HeaderLen)
	packet[0] = 0x45
	message := newForward(packet)
	if len(message) != 1+len(packet) || message[0] != kindForward {
		t.Fatal("unexpected forward message")
	}
}
