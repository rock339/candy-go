// SPDX-License-Identifier: GPL-3.0-or-later

package tun

import (
	"sync/atomic"
	"testing"

	"github.com/rock339/candy-go/internal/core"
)

type testHost struct {
	running atomic.Bool
	tunQ    *core.MsgQueue
	peerQ   *core.MsgQueue
	wsQ     *core.MsgQueue
}

func newTestHost() *testHost {
	h := &testHost{
		tunQ:  core.NewMsgQueue(),
		peerQ: core.NewMsgQueue(),
		wsQ:   core.NewMsgQueue(),
	}
	h.running.Store(true)
	return h
}

func (h *testHost) Running() bool                { return h.running.Load() }
func (h *testHost) Shutdown()                    { h.running.Store(false) }
func (h *testHost) TunMsgQueue() *core.MsgQueue  { return h.tunQ }
func (h *testHost) PeerMsgQueue() *core.MsgQueue { return h.peerQ }
func (h *testHost) WsMsgQueue() *core.MsgQueue   { return h.wsQ }
func (h *testHost) Address() core.IP4            { return core.IP4{} }

// TestHandleTunDeviceCopiesPacket guards against aliasing the reusable read
// buffer: the queued packet must survive subsequent reads.
func TestHandleTunDeviceCopiesPacket(t *testing.T) {
	host := newTestHost()
	tun := New("", 1400, false)
	tun.host = host
	tun.ip = core.MustIP4("10.0.0.1")
	tun.mask = core.PrefixToMask(24)

	buffer := make([]byte, core.IPv4HeaderLen)
	buffer[0] = 0x45
	copy(buffer[12:16], []byte{10, 0, 0, 1})
	copy(buffer[16:20], []byte{10, 0, 0, 2})

	tun.handleTunDevice(buffer)

	// Simulate the next read reusing the buffer.
	for i := range buffer {
		buffer[i] = 0xff
	}

	msg := host.peerQ.Read()
	if msg.Kind != core.MsgPacket {
		t.Fatalf("expected packet, got %d", msg.Kind)
	}
	src, ok := core.PacketSrc(msg.Data)
	if !ok || src.String() != "10.0.0.1" {
		t.Fatalf("queued packet was corrupted: src=%s", src.String())
	}
	dst, _ := core.PacketDst(msg.Data)
	if dst.String() != "10.0.0.2" {
		t.Fatalf("queued packet dst = %s", dst.String())
	}
}

func TestHandleTunDeviceLocalDelivery(t *testing.T) {
	host := newTestHost()
	tun := New("", 1400, false)
	tun.host = host
	tun.ip = core.MustIP4("10.0.0.1")
	tun.mask = core.PrefixToMask(24)

	dev := &recordingDevice{}
	tun.dev = dev

	buffer := make([]byte, core.IPv4HeaderLen)
	buffer[0] = 0x45
	copy(buffer[12:16], []byte{10, 0, 0, 1})
	copy(buffer[16:20], []byte{10, 0, 0, 1})

	tun.handleTunDevice(buffer)
	if dev.writes != 1 {
		t.Fatalf("expected local delivery, writes = %d", dev.writes)
	}
	if msg := host.peerQ.Read(); msg.Kind != core.MsgTimeout {
		t.Fatal("packet should not be queued for remote delivery")
	}
}

type recordingDevice struct {
	writes int
}

func (d *recordingDevice) ReadPacket([]byte) (int, error) { return 0, nil }
func (d *recordingDevice) WritePacket([]byte) error       { d.writes++; return nil }
func (d *recordingDevice) Name() string                   { return "test" }
func (d *recordingDevice) Close() error                   { return nil }
