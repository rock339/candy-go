// SPDX-License-Identifier: GPL-3.0-or-later

package websocket

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/rock339/candy-go/internal/core"
)

type fakeHost struct {
	running atomic.Bool
	tunQ    *core.MsgQueue
	peerQ   *core.MsgQueue
	wsQ     *core.MsgQueue
}

func newFakeHost() *fakeHost {
	h := &fakeHost{
		tunQ:  core.NewMsgQueue(),
		peerQ: core.NewMsgQueue(),
		wsQ:   core.NewMsgQueue(),
	}
	h.running.Store(true)
	return h
}

func (h *fakeHost) Running() bool                { return h.running.Load() }
func (h *fakeHost) Shutdown()                    { h.running.Store(false) }
func (h *fakeHost) TunMsgQueue() *core.MsgQueue  { return h.tunQ }
func (h *fakeHost) PeerMsgQueue() *core.MsgQueue { return h.peerQ }
func (h *fakeHost) WsMsgQueue() *core.MsgQueue   { return h.wsQ }
func (h *fakeHost) Address() core.IP4            { return core.IP4{} }

func authHash(password string, ip core.IP4, timestamp int64) []byte {
	h := sha256.New()
	h.Write([]byte(password))
	h.Write(ip[:])
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(timestamp))
	h.Write(ts[:])
	return h.Sum(nil)
}

// TestHandshakeWithMockServer exercises the full control handshake: VMac,
// DHCP, Auth and route delivery, verifying byte level compatibility.
func TestHandshakeWithMockServer(t *testing.T) {
	const password = "test-password"
	const vmac = "0123456789abcdef"

	serverErr := make(chan error, 1)
	authDone := make(chan struct{})

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()

		authenticated := false
		for {
			messageType, buffer, err := conn.ReadMessage()
			if err != nil {
				if !authenticated {
					serverErr <- err
				}
				return
			}
			if messageType != websocket.BinaryMessage || len(buffer) == 0 {
				continue
			}
			switch buffer[0] {
			case KindVMac:
				if len(buffer) != vmacLen {
					serverErr <- errLength("vmac", len(buffer))
					return
				}
				if string(buffer[1:17]) != vmac {
					serverErr <- errString("vmac mismatch")
					return
				}
				expected := sha256.New()
				expected.Write([]byte(password))
				expected.Write(buffer[1:17])
				var ts [8]byte
				copy(ts[:], buffer[17:25])
				expected.Write(ts[:])
				if !bytes.Equal(buffer[25:57], expected.Sum(nil)) {
					serverErr <- errString("vmac hash mismatch")
					return
				}
			case KindExptTun:
				if _, ok := ParseExptTun(buffer); !ok {
					serverErr <- errString("invalid dhcp message")
					return
				}
				if err := conn.WriteMessage(websocket.BinaryMessage, NewExptTun("10.1.2.3/24", password, time.Now().Unix())); err != nil {
					serverErr <- err
					return
				}
			case KindAuth:
				if len(buffer) != authLen {
					serverErr <- errLength("auth", len(buffer))
					return
				}
				var ip core.IP4
				copy(ip[:], buffer[1:5])
				timestamp := int64(binary.BigEndian.Uint64(buffer[5:13]))
				if !bytes.Equal(buffer[13:], authHash(password, ip, timestamp)) {
					serverErr <- errString("auth hash mismatch")
					return
				}
				if ip.String() != "10.1.2.3" {
					serverErr <- errString("unexpected auth ip")
					return
				}
				route := []byte{KindRoute, 1, 0, 0}
				entry := core.SysRouteEntry{
					Dst:     core.MustIP4("172.16.0.0"),
					Mask:    core.PrefixToMask(16),
					Nexthop: core.MustIP4("10.1.2.1"),
				}
				route = append(route, entry.Encode()...)
				if err := conn.WriteMessage(websocket.BinaryMessage, route); err != nil {
					serverErr <- err
					return
				}
				authenticated = true
				close(authDone)
				time.Sleep(100 * time.Millisecond)
				return
			}
		}
	}))
	defer server.Close()

	uri := "ws" + strings.TrimPrefix(server.URL, "http")
	host := newFakeHost()
	ws := NewClient("", password, uri, 1, "", "0.0.0.0/0", vmac, false, "")
	if err := ws.Run(host); err != nil {
		t.Fatalf("run: %v", err)
	}

	select {
	case <-authDone:
	case err := <-serverErr:
		t.Fatalf("server: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for authentication")
	}

	var tunAddr core.Msg
	for i := 0; i < 3; i++ {
		msg := host.tunQ.Read()
		if msg.Kind == core.MsgTunAddr {
			tunAddr = msg
			break
		}
	}
	if tunAddr.Kind != core.MsgTunAddr {
		t.Fatal("tun address was not delivered")
	}
	if string(tunAddr.Data) != "10.1.2.3/24" {
		t.Fatalf("tun address = %q", tunAddr.Data)
	}
	if got := ws.TunCIDR(); got != "10.1.2.3/24" {
		t.Fatalf("tun cidr = %q", got)
	}

	host.Shutdown()
	ws.Close()
	ws.Wait()

	select {
	case err := <-serverErr:
		t.Fatalf("server: %v", err)
	default:
	}
}

// TestRunAfterClose ensures Run cannot keep a connection alive after Close.
func TestRunAfterClose(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	host := newFakeHost()
	client := NewClient("", "pw", "ws"+strings.TrimPrefix(server.URL, "http"), 1, "", "0.0.0.0/0", "0123456789abcdef", false, "")
	client.Close()
	if err := client.Run(host); err != nil {
		t.Fatalf("Run: %v", err)
	}
	client.Wait()
}

type stringError string

func (e stringError) Error() string { return string(e) }

func errString(message string) error { return stringError(message) }

func errLength(kind string, length int) error {
	return stringError(kind + " message length " + itoa(length))
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	digits := ""
	for value > 0 {
		digits = string(rune('0'+value%10)) + digits
		value /= 10
	}
	return digits
}
