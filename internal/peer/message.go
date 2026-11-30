// SPDX-License-Identifier: GPL-3.0-or-later

// Package peer implements peer discovery, NAT traversal and the encrypted
// peer-to-peer transport used between candy clients.
package peer

import (
	"encoding/binary"
	"math"

	"github.com/rock339/candy-go/internal/core"
	"github.com/rock339/candy-go/internal/utils"
)

// Peer message kinds.
const (
	kindHeartbeat uint8 = 0
	kindForward   uint8 = 1
	kindDelay     uint8 = 2
	kindRoute     uint8 = 4
)

const (
	// RTTLimit marks a route as deleted / unreachable.
	RTTLimit int32 = math.MaxInt32
	retryMin int32 = 30
	retryMax int32 = 3600
	// relayRefreshTicks controls how often a relay-enabled peer re-measures
	// delay and re-advertises routes. The original client used 60 ticks, which
	// made relay failover take up to a minute; 5 ticks keeps convergence fast
	// with negligible extra traffic.
	relayRefreshTicks uint32 = 5
)

const (
	heartbeatLen = 1 + 4 + 4 + 2 + 1
	delayLen     = 1 + 4 + 4 + 8
	routeLen     = 1 + 4 + 4 + 4
)

// newStunRequest builds a minimal RFC 5389 binding request with a change
// request attribute.
func newStunRequest() []byte {
	buf := make([]byte, 28)
	buf[0], buf[1] = 0x00, 0x01 // Binding request
	buf[2], buf[3] = 0x00, 0x08 // attribute length
	buf[4], buf[5], buf[6], buf[7] = 0x21, 0x12, 0xa4, 0x42
	binary.LittleEndian.PutUint32(buf[8:12], utils.RandomUint32())
	binary.LittleEndian.PutUint32(buf[12:16], utils.RandomUint32())
	binary.LittleEndian.PutUint32(buf[16:20], utils.RandomUint32())
	buf[20], buf[21] = 0x00, 0x03 // Change request
	buf[22], buf[23] = 0x00, 0x04
	return buf
}

// parseStunResponse extracts the mapped address from a binding response.
func parseStunResponse(buf []byte) (core.IP4, uint16, bool) {
	var ip core.IP4
	if len(buf) < 20 || binary.BigEndian.Uint16(buf[0:2]) != 0x0101 {
		return ip, 0, false
	}
	length := int(binary.BigEndian.Uint16(buf[2:4]))
	offset := 20
	for pos := 0; pos < length; {
		if offset+pos+4 > len(buf) {
			break
		}
		attrType := binary.BigEndian.Uint16(buf[offset+pos : offset+pos+2])
		attrLen := int(binary.BigEndian.Uint16(buf[offset+pos+2 : offset+pos+4]))
		switch attrType {
		case 0x0001: // MAPPED-ADDRESS
			if offset+pos+12 > len(buf) {
				return ip, 0, false
			}
			if buf[offset+pos+5] != 0x01 { // only IPv4 is supported
				break
			}
			port := binary.BigEndian.Uint16(buf[offset+pos+6 : offset+pos+8])
			copy(ip[:], buf[offset+pos+8:offset+pos+12])
			return ip, port, !ip.IsEmpty() && port != 0
		case 0x0020: // XOR-MAPPED-ADDRESS
			if offset+pos+12 > len(buf) {
				return ip, 0, false
			}
			if buf[offset+pos+5] != 0x01 { // only IPv4 is supported
				break
			}
			port := binary.BigEndian.Uint16(buf[offset+pos+6:offset+pos+8]) ^ 0x2112
			copy(ip[:], buf[offset+pos+8:offset+pos+12])
			ip[0] ^= 0x21
			ip[1] ^= 0x12
			ip[2] ^= 0xa4
			ip[3] ^= 0x42
			return ip, port, !ip.IsEmpty() && port != 0
		}
		pos += 4 + attrLen
		pos = (pos + 3) &^ 3
	}
	return ip, 0, false
}

func newHeartbeat(tunIP core.IP4, ack uint8) []byte {
	buf := make([]byte, heartbeatLen)
	buf[0] = kindHeartbeat
	copy(buf[1:5], tunIP[:])
	buf[11] = ack
	return buf
}

func newForward(packet []byte) []byte {
	buf := make([]byte, 1+len(packet))
	buf[0] = kindForward
	copy(buf[1:], packet)
	return buf
}

type delayMessage struct {
	src       core.IP4
	dst       core.IP4
	timestamp int64
}

func newDelay(src, dst core.IP4, timestamp int64) []byte {
	buf := make([]byte, delayLen)
	buf[0] = kindDelay
	copy(buf[1:5], src[:])
	copy(buf[5:9], dst[:])
	binary.BigEndian.PutUint64(buf[9:17], uint64(timestamp))
	return buf
}

func parseDelay(buf []byte) (delayMessage, bool) {
	var msg delayMessage
	if len(buf) < delayLen || buf[0] != kindDelay {
		return msg, false
	}
	copy(msg.src[:], buf[1:5])
	copy(msg.dst[:], buf[5:9])
	msg.timestamp = int64(binary.BigEndian.Uint64(buf[9:17]))
	return msg, true
}

type routeMessage struct {
	dst  core.IP4
	next core.IP4
	rtt  int32
}

func newRoute(dst, next core.IP4, rtt int32, cost int) []byte {
	if rtt != RTTLimit {
		rtt += int32(cost)
	}
	buf := make([]byte, routeLen)
	buf[0] = kindRoute
	copy(buf[1:5], dst[:])
	copy(buf[5:9], next[:])
	binary.BigEndian.PutUint32(buf[9:13], uint32(rtt))
	return buf
}

func parseRoute(buf []byte) (routeMessage, bool) {
	var msg routeMessage
	if len(buf) < routeLen || buf[0] != kindRoute {
		return msg, false
	}
	copy(msg.dst[:], buf[1:5])
	copy(msg.next[:], buf[5:9])
	msg.rtt = int32(binary.BigEndian.Uint32(buf[9:13]))
	return msg, true
}
