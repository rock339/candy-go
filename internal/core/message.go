// SPDX-License-Identifier: GPL-3.0-or-later

package core

import (
	"sync"
	"time"
)

// MsgKind identifies the type of an inter-module message.
type MsgKind int

const (
	// MsgTimeout is returned by MsgQueue.Read when no message arrived within
	// one second. It mirrors the blocking-with-timeout behaviour of the
	// original C++ queue.
	MsgTimeout MsgKind = iota
	MsgPacket
	MsgTunAddr
	MsgSysRt
	MsgTryP2P
	MsgPubInfo
	MsgDiscovery
)

// PubInfo describes a NAT endpoint discovered through the server or STUN.
type PubInfo struct {
	Src   IP4
	Dst   IP4
	IP    IP4
	Port  uint16
	Local bool
}

// Msg is a queued inter-module message. Data holds raw packets, CIDR strings
// or route entries depending on Kind. Info is only used by MsgPubInfo.
type Msg struct {
	Kind MsgKind
	Data []byte
	Info PubInfo
}

// MsgQueue is an unbounded message queue with a one second read timeout, used
// to decouple the TUN, peer and WebSocket modules.
type MsgQueue struct {
	mu    sync.Mutex
	queue []Msg
	sig   chan struct{}
}

// NewMsgQueue creates an empty message queue.
func NewMsgQueue() *MsgQueue {
	return &MsgQueue{sig: make(chan struct{}, 1)}
}

// maxQueuedPackets bounds the number of data packets waiting in a queue to
// avoid unbounded memory growth under a flood.
const maxQueuedPackets = 4096

// Write appends a message. When limit is greater than zero and the queue is
// already at or above the limit, the message is dropped. Data packets are also
// capped at maxQueuedPackets regardless of limit.
func (q *MsgQueue) Write(msg Msg, limit int) {
	q.mu.Lock()
	if limit > 0 && len(q.queue) >= limit {
		q.mu.Unlock()
		return
	}
	if msg.Kind == MsgPacket && len(q.queue) >= maxQueuedPackets {
		q.mu.Unlock()
		return
	}
	q.queue = append(q.queue, msg)
	q.mu.Unlock()
	select {
	case q.sig <- struct{}{}:
	default:
	}
}

// Read returns the oldest message, or MsgTimeout after one second.
func (q *MsgQueue) Read() Msg {
	deadline := time.Now().Add(time.Second)
	for {
		q.mu.Lock()
		if len(q.queue) > 0 {
			msg := q.queue[0]
			q.queue[0] = Msg{}
			q.queue = q.queue[1:]
			q.mu.Unlock()
			return msg
		}
		q.mu.Unlock()

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return Msg{Kind: MsgTimeout}
		}
		timer := time.NewTimer(remaining)
		select {
		case <-q.sig:
			timer.Stop()
		case <-timer.C:
			return Msg{Kind: MsgTimeout}
		}
	}
}

// Clear drops all queued messages.
func (q *MsgQueue) Clear() {
	q.mu.Lock()
	q.queue = nil
	q.mu.Unlock()
	for {
		select {
		case <-q.sig:
		default:
			return
		}
	}
}
