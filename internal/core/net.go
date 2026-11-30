// SPDX-License-Identifier: GPL-3.0-or-later

// Package core contains the shared wire types, address helpers and message
// queue used by the client modules. It intentionally mirrors the C++ core
// module of the original candy implementation.
package core

import (
	"encoding/binary"
	"fmt"
	"net"
)

// IPv4HeaderLen is the size of an IPv4 header without options.
const IPv4HeaderLen = 20

// IP4 is a 4 byte IPv4 address stored in network byte order. Being an array it
// is comparable and can be used as a map key.
type IP4 [4]byte

// ParseIP4 parses a dotted IPv4 address.
func ParseIP4(value string) (IP4, error) {
	var ip IP4
	parsed := net.ParseIP(value)
	if parsed == nil {
		return ip, fmt.Errorf("invalid ipv4 address: %q", value)
	}
	v4 := parsed.To4()
	if v4 == nil {
		return ip, fmt.Errorf("not an ipv4 address: %q", value)
	}
	copy(ip[:], v4)
	return ip, nil
}

// MustIP4 parses a dotted IPv4 address and returns the zero address on error.
// It is only used for well known literal addresses.
func MustIP4(value string) IP4 {
	ip, err := ParseIP4(value)
	if err != nil {
		return IP4{}
	}
	return ip
}

// String returns the dotted decimal form of the address.
func (ip IP4) String() string {
	return net.IP(ip[:]).String()
}

// IsEmpty reports whether the address is 0.0.0.0.
func (ip IP4) IsEmpty() bool {
	return ip == IP4{}
}

// Uint32 returns the address as a big endian numeric value.
func (ip IP4) Uint32() uint32 {
	return binary.BigEndian.Uint32(ip[:])
}

// FromUint32 builds an IP4 from a big endian numeric value.
func FromUint32(value uint32) IP4 {
	var ip IP4
	binary.BigEndian.PutUint32(ip[:], value)
	return ip
}

// And returns the bitwise AND of two addresses.
func (ip IP4) And(other IP4) IP4 {
	var out IP4
	for i := range out {
		out[i] = ip[i] & other[i]
	}
	return out
}

// Or returns the bitwise OR of two addresses.
func (ip IP4) Or(other IP4) IP4 {
	var out IP4
	for i := range out {
		out[i] = ip[i] | other[i]
	}
	return out
}

// Xor returns the bitwise XOR of two addresses.
func (ip IP4) Xor(other IP4) IP4 {
	var out IP4
	for i := range out {
		out[i] = ip[i] ^ other[i]
	}
	return out
}

// Not returns the bitwise complement of the address.
func (ip IP4) Not() IP4 {
	var out IP4
	for i := range out {
		out[i] = ^ip[i]
	}
	return out
}

// Next returns the address incremented by one in network byte order.
func (ip IP4) Next() IP4 {
	out := ip
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			break
		}
	}
	return out
}

// Prefix returns the number of leading one bits, i.e. the CIDR prefix length.
func (ip IP4) Prefix() int {
	count := 0
	for _, b := range ip {
		for bit := 7; bit >= 0; bit-- {
			if b&(1<<bit) == 0 {
				return count
			}
			count++
		}
	}
	return count
}

// PrefixToMask converts a CIDR prefix length into a netmask.
func PrefixToMask(prefix int) IP4 {
	var mask IP4
	if prefix < 0 {
		prefix = 0
	}
	if prefix > 32 {
		prefix = 32
	}
	for i := 0; i < prefix; i++ {
		mask[i/8] |= 0x80 >> (i % 8)
	}
	return mask
}

// Address is an IPv4 address with its netmask.
type Address struct {
	Host IP4
	Mask IP4
}

// ParseAddress parses a CIDR string such as 192.168.202.1/24.
func ParseAddress(cidr string) (Address, error) {
	var addr Address
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return addr, fmt.Errorf("invalid cidr %q: %w", cidr, err)
	}
	hostStr := cidr
	if idx := indexByte(cidr, '/'); idx >= 0 {
		hostStr = cidr[:idx]
	}
	host, err := ParseIP4(hostStr)
	if err != nil {
		return addr, err
	}
	mask := network.Mask
	if len(mask) != 4 {
		return addr, fmt.Errorf("invalid ipv4 mask in %q", cidr)
	}
	copy(addr.Mask[:], mask)
	addr.Host = host
	return addr, nil
}

func indexByte(value string, target byte) int {
	for i := 0; i < len(value); i++ {
		if value[i] == target {
			return i
		}
	}
	return -1
}

// Net returns the network address (host AND mask).
func (a Address) Net() IP4 {
	return a.Host.And(a.Mask)
}

// Next returns the next usable address in the same network.
func (a Address) Next() Address {
	return Address{
		Mask: a.Mask,
		Host: a.Net().Or(a.Mask.Not().And(a.Host.Next())),
	}
}

// IsValid reports whether the address is neither the network nor broadcast
// address.
func (a Address) IsValid() bool {
	if a.Mask.Not().And(a.Host).IsEmpty() {
		return false
	}
	if a.Mask.Or(a.Host).Not().IsEmpty() {
		return false
	}
	return true
}

// IsEmpty reports whether both host and mask are zero.
func (a Address) IsEmpty() bool {
	return a.Host.IsEmpty() && a.Mask.IsEmpty()
}

// ToCIDR returns the CIDR form of the address.
func (a Address) ToCIDR() string {
	return fmt.Sprintf("%s/%d", a.Host.String(), a.Mask.Prefix())
}

// SysRouteEntry is a single system route pushed by the server.
type SysRouteEntry struct {
	Dst     IP4
	Mask    IP4
	Nexthop IP4
}

// Encode serialises the entry into the 12 byte wire form.
func (e SysRouteEntry) Encode() []byte {
	buf := make([]byte, 12)
	copy(buf[0:4], e.Dst[:])
	copy(buf[4:8], e.Mask[:])
	copy(buf[8:12], e.Nexthop[:])
	return buf
}

// DecodeSysRouteEntry parses a 12 byte wire route entry.
func DecodeSysRouteEntry(buf []byte) SysRouteEntry {
	var entry SysRouteEntry
	copy(entry.Dst[:], buf[0:4])
	copy(entry.Mask[:], buf[4:8])
	copy(entry.Nexthop[:], buf[8:12])
	return entry
}

// IP4Header helpers work directly on raw packet buffers to avoid copying.

// IsIPv4 reports whether the packet starts with an IPv4 header.
func IsIPv4(packet []byte) bool {
	return len(packet) >= IPv4HeaderLen && packet[0]>>4 == 4
}

// IsIPIP reports whether the packet is IPv4-in-IPv4.
func IsIPIP(packet []byte) bool {
	return len(packet) >= IPv4HeaderLen && packet[9] == 0x04
}

// PacketSrc returns the source address of an IPv4 packet.
func PacketSrc(packet []byte) (IP4, bool) {
	var ip IP4
	if len(packet) < IPv4HeaderLen {
		return ip, false
	}
	copy(ip[:], packet[12:16])
	return ip, true
}

// PacketDst returns the destination address of an IPv4 packet.
func PacketDst(packet []byte) (IP4, bool) {
	var ip IP4
	if len(packet) < IPv4HeaderLen {
		return ip, false
	}
	copy(ip[:], packet[16:20])
	return ip, true
}

// Encapsulate prepends an IPv4-in-IPv4 header to packet with the given outer
// source and destination. Only the fields used for forwarding are populated,
// matching the original implementation.
func Encapsulate(packet []byte, src, dst IP4) []byte {
	out := make([]byte, IPv4HeaderLen+len(packet))
	// out[0:IPv4HeaderLen] is zeroed; version/ihl intentionally left at zero.
	out[9] = 0x04
	copy(out[12:16], src[:])
	copy(out[16:20], dst[:])
	copy(out[IPv4HeaderLen:], packet)
	return out
}
