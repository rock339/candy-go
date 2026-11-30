// SPDX-License-Identifier: GPL-3.0-or-later

package core

import "testing"

func TestParseAddress(t *testing.T) {
	address, err := ParseAddress("192.168.202.1/24")
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if got := address.Host.String(); got != "192.168.202.1" {
		t.Fatalf("host = %s", got)
	}
	if got := address.Mask.Prefix(); got != 24 {
		t.Fatalf("prefix = %d", got)
	}
	if got := address.Net().String(); got != "192.168.202.0" {
		t.Fatalf("net = %s", got)
	}
	if got := address.ToCIDR(); got != "192.168.202.1/24" {
		t.Fatalf("cidr = %s", got)
	}
}

func TestAddressNext(t *testing.T) {
	address, err := ParseAddress("10.0.0.1/24")
	if err != nil {
		t.Fatal(err)
	}
	next := address.Next()
	if got := next.Host.String(); got != "10.0.0.2" {
		t.Fatalf("next = %s", got)
	}
	if !next.IsValid() {
		t.Fatalf("next should be valid")
	}
}

func TestAddressValidity(t *testing.T) {
	network, _ := ParseAddress("10.0.0.0/24")
	if network.IsValid() {
		t.Fatal("network address should be invalid")
	}
	broadcast, _ := ParseAddress("10.0.0.255/24")
	if broadcast.IsValid() {
		t.Fatal("broadcast address should be invalid")
	}
	host, _ := ParseAddress("10.0.0.7/24")
	if !host.IsValid() {
		t.Fatal("host address should be valid")
	}
}

func TestIP4Next(t *testing.T) {
	if got := MustIP4("192.168.1.255").Next().String(); got != "192.168.2.0" {
		t.Fatalf("next = %s", got)
	}
}

func TestPrefixToMask(t *testing.T) {
	if got := PrefixToMask(24).String(); got != "255.255.255.0" {
		t.Fatalf("mask = %s", got)
	}
	if got := PrefixToMask(0).String(); got != "0.0.0.0" {
		t.Fatalf("mask = %s", got)
	}
}

func TestEncapsulate(t *testing.T) {
	inner := make([]byte, IPv4HeaderLen)
	inner[0] = 0x45
	inner[16] = 8
	inner[19] = 8
	packet := Encapsulate(inner, MustIP4("10.0.0.1"), MustIP4("10.0.0.2"))
	if !IsIPIP(packet) {
		t.Fatal("encapsulated packet should be IPIP")
	}
	dst, ok := PacketDst(packet)
	if !ok || dst.String() != "10.0.0.2" {
		t.Fatalf("outer dst = %s", dst.String())
	}
	if len(packet) != 2*IPv4HeaderLen {
		t.Fatalf("length = %d", len(packet))
	}
}

func TestMsgQueueTimeout(t *testing.T) {
	queue := NewMsgQueue()
	if msg := queue.Read(); msg.Kind != MsgTimeout {
		t.Fatalf("expected timeout, got %d", msg.Kind)
	}
	queue.Write(Msg{Kind: MsgPacket, Data: []byte{1, 2, 3}}, 0)
	msg := queue.Read()
	if msg.Kind != MsgPacket || len(msg.Data) != 3 {
		t.Fatalf("unexpected message: %+v", msg)
	}
}

func TestMsgQueueLimit(t *testing.T) {
	queue := NewMsgQueue()
	queue.Write(Msg{Kind: MsgPacket}, 1)
	queue.Write(Msg{Kind: MsgPacket}, 1)
	queue.Clear()
	if msg := queue.Read(); msg.Kind != MsgTimeout {
		t.Fatalf("queue should be empty, got %d", msg.Kind)
	}
}

func TestMsgQueuePacketCap(t *testing.T) {
	queue := NewMsgQueue()
	for i := 0; i < maxQueuedPackets+16; i++ {
		queue.Write(Msg{Kind: MsgPacket, Data: []byte{1}}, 0)
	}
	count := 0
	for {
		msg := queue.Read()
		if msg.Kind == MsgTimeout {
			break
		}
		count++
		if count > maxQueuedPackets+16 {
			t.Fatal("packet queue cap was not enforced")
		}
	}
	if count != maxQueuedPackets {
		t.Fatalf("queued packets = %d, want %d", count, maxQueuedPackets)
	}
}
