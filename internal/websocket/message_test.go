// SPDX-License-Identifier: GPL-3.0-or-later

package websocket

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/rock339/candy-go/internal/core"
)

func TestAuthEncoding(t *testing.T) {
	ip := core.MustIP4("192.168.202.5")
	password := "secret"
	timestamp := int64(1700000000)
	message := NewAuth(ip, password, timestamp)

	if len(message) != authLen {
		t.Fatalf("length = %d", len(message))
	}
	if message[0] != KindAuth {
		t.Fatalf("type = %d", message[0])
	}
	if !bytes.Equal(message[1:5], ip[:]) {
		t.Fatal("ip mismatch")
	}
	if got := binary.BigEndian.Uint64(message[5:13]); int64(got) != timestamp {
		t.Fatalf("timestamp = %d", got)
	}

	h := sha256.New()
	h.Write([]byte(password))
	h.Write(ip[:])
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(timestamp))
	h.Write(ts[:])
	if !bytes.Equal(message[13:], h.Sum(nil)) {
		t.Fatal("hash mismatch")
	}
}

func TestVMacEncoding(t *testing.T) {
	vmac := "0123456789abcdef"
	message := NewVMac(vmac, "pw", 42)
	if len(message) != vmacLen {
		t.Fatalf("length = %d", len(message))
	}
	if string(message[1:17]) != vmac {
		t.Fatalf("vmac = %q", message[1:17])
	}
	h := sha256.New()
	h.Write([]byte("pw"))
	h.Write(message[1:17])
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], 42)
	h.Write(ts[:])
	if !bytes.Equal(message[25:], h.Sum(nil)) {
		t.Fatal("hash mismatch")
	}
}

func TestParseExptTun(t *testing.T) {
	message := NewExptTun("10.0.0.5/24", "pw", 100)
	parsed, ok := ParseExptTun(message)
	if !ok {
		t.Fatal("parse failed")
	}
	if parsed.CIDR != "10.0.0.5/24" {
		t.Fatalf("cidr = %q", parsed.CIDR)
	}
	if parsed.Timestamp != 100 {
		t.Fatalf("timestamp = %d", parsed.Timestamp)
	}
}

func TestConnEncoding(t *testing.T) {
	src := core.MustIP4("10.0.0.1")
	dst := core.MustIP4("10.0.0.2")
	ip := core.MustIP4("203.0.113.9")
	message := NewConn(src, dst, ip, 40000)
	if len(message) != connLen {
		t.Fatalf("length = %d", len(message))
	}
	info, ok := ParseConn(message)
	if !ok {
		t.Fatal("parse failed")
	}
	if info.Src != src || info.Dst != dst || info.IP != ip || info.Port != 40000 {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestConnLocalEncoding(t *testing.T) {
	src := core.MustIP4("10.0.0.1")
	dst := core.MustIP4("10.0.0.2")
	ip := core.MustIP4("192.168.1.10")
	message := NewConnLocal(src, dst, ip, 5000)
	if len(message) != connLocalLen {
		t.Fatalf("length = %d", len(message))
	}
	info, ok := ParseConnLocal(message)
	if !ok {
		t.Fatal("parse failed")
	}
	if !info.Local || info.Port != 5000 || info.IP != ip {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestParseRoute(t *testing.T) {
	entries := []core.SysRouteEntry{
		{Dst: core.MustIP4("172.16.0.0"), Mask: core.PrefixToMask(16), Nexthop: core.MustIP4("10.0.0.2")},
		{Dst: core.MustIP4("172.17.0.0"), Mask: core.PrefixToMask(16), Nexthop: core.MustIP4("10.0.0.3")},
	}
	buffer := make([]byte, sysRouteHdr)
	buffer[0] = KindRoute
	buffer[1] = uint8(len(entries))
	for _, entry := range entries {
		buffer = append(buffer, entry.Encode()...)
	}
	parsed, ok := ParseRoute(buffer)
	if !ok || len(parsed) != 2 {
		t.Fatalf("parse failed: %v %d", ok, len(parsed))
	}
	if parsed[1].Nexthop != entries[1].Nexthop {
		t.Fatalf("nexthop = %s", parsed[1].Nexthop.String())
	}
}

func TestMultiLength(t *testing.T) {
	message := NewMulti(3)
	if len(message) != multiLen {
		t.Fatalf("length = %d", len(message))
	}
	if message[0] != KindMulti || message[1] != 3 {
		t.Fatalf("unexpected multi header: %v", message[:2])
	}
}
