// SPDX-License-Identifier: GPL-3.0-or-later

// Package websocket implements the control and data WebSocket connections used
// by the candy client protocol. The wire format is byte compatible with the
// original C++ client and with the cacao server.
package websocket

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/rock339/candy-go/internal/core"
)

// WebSocket message kinds shared by the client and server.
const (
	KindAuth      uint8 = 0
	KindForward   uint8 = 1
	KindExptTun   uint8 = 2
	KindUDP4Conn  uint8 = 3
	KindVMac      uint8 = 4
	KindDiscovery uint8 = 5
	KindRoute     uint8 = 6
	KindMulti     uint8 = 7
	KindJoin      uint8 = 8
	KindGeneral   uint8 = 255
)

// General message subtypes.
const geLocalUDP4Conn uint8 = 0

// Wire sizes.
const (
	authLen       = 1 + 4 + 8 + sha256.Size
	exptTunLen    = 1 + 8 + 32 + sha256.Size
	vmacLen       = 1 + 16 + 8 + sha256.Size
	connLen       = 1 + 4 + 4 + 4 + 2
	discoveryLen  = 1 + 4 + 4
	multiLen      = 1 + 1 + 32
	generalLen    = 1 + 1 + 2 + 4 + 4
	connLocalLen  = generalLen + 4 + 2
	forwardLen    = 1 + core.IPv4HeaderLen
	sysRouteHdr   = 1 + 1 + 2
	routeEntryLen = 12
)

// NewAuth builds an AUTH message: type, address, timestamp and SHA-256 hash of
// password||address||timestamp (all integers big endian).
func NewAuth(ip core.IP4, password string, timestamp int64) []byte {
	buf := make([]byte, authLen)
	buf[0] = KindAuth
	copy(buf[1:5], ip[:])
	binary.BigEndian.PutUint64(buf[5:13], uint64(timestamp))
	hash := hashAuth(password, ip, timestamp)
	copy(buf[13:], hash[:])
	return buf
}

// NewExptTun builds a DHCP/expected-address message.
func NewExptTun(cidr, password string, timestamp int64) []byte {
	buf := make([]byte, exptTunLen)
	buf[0] = KindExptTun
	binary.BigEndian.PutUint64(buf[1:9], uint64(timestamp))
	copy(buf[9:41], cidr)
	hash := hashExptTun(password, timestamp)
	copy(buf[41:], hash[:])
	return buf
}

// NewVMac builds a virtual MAC message. vmac must be at most 16 bytes.
func NewVMac(vmac, password string, timestamp int64) []byte {
	buf := make([]byte, vmacLen)
	buf[0] = KindVMac
	copy(buf[1:17], truncateBytes(vmac, 16))
	binary.BigEndian.PutUint64(buf[17:25], uint64(timestamp))
	hash := hashVMac(password, buf[1:17], timestamp)
	copy(buf[25:], hash[:])
	return buf
}

// NewConn builds a peer endpoint message forwarded through the server.
func NewConn(src, dst, ip core.IP4, port uint16) []byte {
	buf := make([]byte, connLen)
	buf[0] = KindUDP4Conn
	copy(buf[1:5], src[:])
	copy(buf[5:9], dst[:])
	copy(buf[9:13], ip[:])
	binary.BigEndian.PutUint16(buf[13:15], port)
	return buf
}

// NewConnLocal builds a local peer endpoint message.
func NewConnLocal(src, dst, ip core.IP4, port uint16) []byte {
	buf := make([]byte, connLocalLen)
	buf[0] = KindGeneral
	buf[1] = geLocalUDP4Conn
	copy(buf[4:8], src[:])
	copy(buf[8:12], dst[:])
	copy(buf[12:16], ip[:])
	binary.BigEndian.PutUint16(buf[16:18], port)
	return buf
}

// NewDiscovery builds a discovery message.
func NewDiscovery(src, dst core.IP4) []byte {
	buf := make([]byte, discoveryLen)
	buf[0] = KindDiscovery
	copy(buf[1:5], src[:])
	copy(buf[5:9], dst[:])
	return buf
}

// NewMulti builds a relay negotiation request. The key is filled in by the
// server and echoed back.
func NewMulti(count uint8) []byte {
	buf := make([]byte, multiLen)
	buf[0] = KindMulti
	buf[1] = count
	return buf
}

func truncateBytes(value string, size int) []byte {
	out := make([]byte, size)
	copy(out, value)
	return out
}

func hashAuth(password string, ip core.IP4, timestamp int64) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(password))
	_, _ = h.Write(ip[:])
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(timestamp))
	_, _ = h.Write(ts[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hashExptTun(password string, timestamp int64) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(password))
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(timestamp))
	_, _ = h.Write(ts[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hashVMac(password string, vmac []byte, timestamp int64) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(password))
	_, _ = h.Write(vmac)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(timestamp))
	_, _ = h.Write(ts[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ParsedExptTun is the decoded payload of an expected-address message.
type ParsedExptTun struct {
	Timestamp int64
	CIDR      string
	Hash      [32]byte
}

// ParseExptTun decodes an expected-address message.
func ParseExptTun(buf []byte) (ParsedExptTun, bool) {
	var msg ParsedExptTun
	if len(buf) < exptTunLen || buf[0] != KindExptTun {
		return msg, false
	}
	msg.Timestamp = int64(binary.BigEndian.Uint64(buf[1:9]))
	cidr := buf[9:41]
	for i, b := range cidr {
		if b == 0 {
			cidr = cidr[:i]
			break
		}
	}
	msg.CIDR = string(cidr)
	copy(msg.Hash[:], buf[41:73])
	return msg, true
}

// ParseConn decodes a peer endpoint message.
func ParseConn(buf []byte) (core.PubInfo, bool) {
	var info core.PubInfo
	if len(buf) < connLen || buf[0] != KindUDP4Conn {
		return info, false
	}
	copy(info.Src[:], buf[1:5])
	copy(info.Dst[:], buf[5:9])
	copy(info.IP[:], buf[9:13])
	info.Port = binary.BigEndian.Uint16(buf[13:15])
	return info, true
}

// ParseConnLocal decodes a local peer endpoint message.
func ParseConnLocal(buf []byte) (core.PubInfo, bool) {
	var info core.PubInfo
	if len(buf) < connLocalLen || buf[0] != KindGeneral || buf[1] != geLocalUDP4Conn {
		return info, false
	}
	copy(info.Src[:], buf[4:8])
	copy(info.Dst[:], buf[8:12])
	copy(info.IP[:], buf[12:16])
	info.Port = binary.BigEndian.Uint16(buf[16:18])
	info.Local = true
	return info, true
}

// ParseDiscovery decodes a discovery message.
func ParseDiscovery(buf []byte) (src, dst core.IP4, ok bool) {
	if len(buf) < discoveryLen || buf[0] != KindDiscovery {
		return src, dst, false
	}
	copy(src[:], buf[1:5])
	copy(dst[:], buf[5:9])
	return src, dst, true
}

// ParseRoute decodes a system route message into its entries.
func ParseRoute(buf []byte) ([]core.SysRouteEntry, bool) {
	if len(buf) < sysRouteHdr || buf[0] != KindRoute {
		return nil, false
	}
	count := int(buf[1])
	entries := make([]core.SysRouteEntry, 0, count)
	for i := 0; i < count; i++ {
		offset := sysRouteHdr + i*routeEntryLen
		if offset+routeEntryLen > len(buf) {
			break
		}
		entries = append(entries, core.DecodeSysRouteEntry(buf[offset:offset+routeEntryLen]))
	}
	return entries, true
}
