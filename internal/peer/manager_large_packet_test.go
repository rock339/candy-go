// SPDX-License-Identifier: GPL-3.0-or-later

package peer

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"

	"github.com/rock339/candy-go/internal/core"
)

type testHost struct {
	running atomic.Bool
	tun     *core.MsgQueue
	peer    *core.MsgQueue
	ws      *core.MsgQueue
}

func newTestHost() *testHost {
	h := &testHost{
		tun:  core.NewMsgQueue(),
		peer: core.NewMsgQueue(),
		ws:   core.NewMsgQueue(),
	}
	h.running.Store(true)
	return h
}

func (h *testHost) Running() bool                { return h.running.Load() }
func (h *testHost) Shutdown()                    { h.running.Store(false) }
func (h *testHost) TunMsgQueue() *core.MsgQueue  { return h.tun }
func (h *testHost) PeerMsgQueue() *core.MsgQueue { return h.peer }
func (h *testHost) WsMsgQueue() *core.MsgQueue   { return h.ws }
func (h *testHost) Address() core.IP4            { return core.IP4{} }

// TestPollLoopReceivesLargeDatagram guards the P2P receive buffer. With an MTU
// of 9000 the encrypted datagram is larger than a single Ethernet frame; it
// must not be truncated and dropped.
func TestPollLoopReceivesLargeDatagram(t *testing.T) {
	manager := NewManager("password", "", 0, 0, 0, "")
	host := newTestHost()
	manager.host = host

	addr, err := core.ParseAddress("10.0.0.1/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.handleTunAddr([]byte(addr.ToCIDR())); err != nil {
		t.Fatal(err)
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	manager.wg.Add(1)
	go func() {
		manager.pollLoop(conn)
		close(done)
	}()
	t.Cleanup(func() {
		host.running.Store(false)
		_ = conn.Close()
		<-done
	})

	sender, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })

	packet := make([]byte, 9000)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[16:20], addr.Host[:])

	encrypted, err := encryptGCM(manager.currentAEAD(), newForward(packet))
	if err != nil {
		t.Fatal(err)
	}
	if len(encrypted) <= 1500 {
		t.Fatalf("test datagram must exceed 1500 bytes, got %d", len(encrypted))
	}
	if _, err := sender.Write(encrypted); err != nil {
		t.Fatal(err)
	}

	msg := host.tun.Read()
	if msg.Kind != core.MsgPacket {
		t.Fatalf("large datagram was not delivered: kind=%d", int(msg.Kind))
	}
	if !bytes.Equal(msg.Data, packet) {
		t.Fatalf("packet corrupted or truncated: got %d bytes, want %d", len(msg.Data), len(packet))
	}
}
