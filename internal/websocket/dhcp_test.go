// SPDX-License-Identifier: GPL-3.0-or-later

package websocket

import "testing"

func TestAcceptExptTunMatchesRequest(t *testing.T) {
	client := NewClient("", "pw", "wss://example.com", 1, "", "", "", false, "")
	request := NewExptTun("192.168.202.1/24", "pw", 12345)
	msg, ok := ParseExptTun(request)
	if !ok {
		t.Fatal("request does not parse")
	}

	client.exptMu.Lock()
	client.exptTimestamp = msg.Timestamp
	client.exptHash = msg.Hash
	client.exptPending = true
	client.exptMu.Unlock()

	if !client.acceptExptTun(msg) {
		t.Fatal("response matching the request was rejected")
	}
	if client.acceptExptTun(msg) {
		t.Fatal("a replayed response was accepted")
	}
}

func TestAcceptExptTunRejectsMismatch(t *testing.T) {
	client := NewClient("", "pw", "wss://example.com", 1, "", "", "", false, "")
	request := NewExptTun("192.168.202.1/24", "pw", 12345)
	msg, ok := ParseExptTun(request)
	if !ok {
		t.Fatal("request does not parse")
	}

	client.exptMu.Lock()
	client.exptTimestamp = msg.Timestamp + 1
	client.exptHash = msg.Hash
	client.exptPending = true
	client.exptMu.Unlock()
	if client.acceptExptTun(msg) {
		t.Fatal("response with a different timestamp was accepted")
	}

	client.exptMu.Lock()
	client.exptTimestamp = msg.Timestamp
	client.exptHash = msg.Hash
	client.exptHash[0] ^= 0xff
	client.exptMu.Unlock()
	if client.acceptExptTun(msg) {
		t.Fatal("response with a different hash was accepted")
	}
}
