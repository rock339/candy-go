// SPDX-License-Identifier: GPL-3.0-or-later

package websocket

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/rock339/candy-go/internal/core"
	"github.com/rock339/candy-go/internal/utils"
)

const (
	relayPingInterval    = 15 * time.Second
	relayDataReadTimeout = 45 * time.Second
)

// relay multiplexes relayed IPv4 packets over the negotiated data
// connections. On the client side the control connection stays responsible for
// signaling while data connections only carry FORWARD messages.
type relay struct {
	queue       *core.MsgQueue
	running     atomic.Bool
	connections atomic.Int32

	mu     sync.Mutex
	key    [32]byte
	target int

	conns sync.Map
}

func newRelay() *relay {
	r := &relay{queue: core.NewMsgQueue()}
	r.running.Store(true)
	return r
}

func (r *relay) setKey(key []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	copy(r.key[:], key)
}

// closeAll closes every live data connection and stops the relay.
func (r *relay) closeAll() {
	r.running.Store(false)
	r.conns.Range(func(key, _ any) bool {
		if conn, ok := key.(*websocket.Conn); ok {
			_ = conn.Close()
		}
		return true
	})
}

// run serves one joined data connection until it fails or the client stops.
func (r *relay) run(conn *websocket.Conn, receive func([]byte), active func() bool) {
	r.conns.Store(conn, struct{}{})
	defer r.conns.Delete(conn)
	defer r.connections.Add(-1)
	r.connections.Add(1)

	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(relayDataReadTimeout))
		_ = conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(3*time.Second))
		return nil
	})
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(relayDataReadTimeout))
	})

	var connected atomic.Bool
	connected.Store(true)

	senderDone := make(chan struct{})
	go func() {
		defer close(senderDone)
		for r.running.Load() && connected.Load() && active() {
			msg := r.queue.Read()
			if msg.Kind != core.MsgPacket {
				continue
			}
			// The connection may have died while Read was waiting; put the
			// packet back so another connection can carry it.
			if !r.running.Load() || !connected.Load() || !active() {
				r.queue.Write(msg, 0)
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if err := conn.WriteMessage(websocket.BinaryMessage, msg.Data); err != nil {
				utils.Debugf("data websocket send failed: %v", err)
				connected.Store(false)
				_ = conn.Close()
				return
			}
		}
	}()

	stopPing := make(chan struct{})
	go func() {
		ticker := time.NewTicker(relayPingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopPing:
				return
			case <-ticker.C:
				if !connected.Load() {
					return
				}
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(3*time.Second)); err != nil {
					connected.Store(false)
					_ = conn.Close()
					return
				}
			}
		}
	}()

	for r.running.Load() && connected.Load() && active() {
		_ = conn.SetReadDeadline(time.Now().Add(relayDataReadTimeout))
		messageType, buffer, err := conn.ReadMessage()
		if err != nil {
			break
		}
		if messageType != websocket.BinaryMessage {
			break
		}
		if len(buffer) < forwardLen || buffer[0] != KindForward {
			break
		}
		receive(buffer)
	}

	close(stopPing)
	connected.Store(false)
	_ = conn.Close()
	<-senderDone
	if r.connections.Load() == 0 {
		r.queue.Clear()
	}
}
