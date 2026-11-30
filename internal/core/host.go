// SPDX-License-Identifier: GPL-3.0-or-later

package core

// Host is implemented by the client orchestrator. Modules use it to reach the
// shared queues, the current TUN address and the shutdown state without
// depending on the concrete client package.
type Host interface {
	// Running reports whether the client should keep running.
	Running() bool
	// Shutdown requests a graceful shutdown of all modules.
	Shutdown()
	// TunMsgQueue returns the queue feeding the TUN module.
	TunMsgQueue() *MsgQueue
	// PeerMsgQueue returns the queue feeding the peer module.
	PeerMsgQueue() *MsgQueue
	// WsMsgQueue returns the queue feeding the WebSocket module.
	WsMsgQueue() *MsgQueue
	// Address returns the current TUN IPv4 address.
	Address() IP4
}
