// SPDX-License-Identifier: GPL-3.0-or-later

package peer

import (
	"net"
	"testing"
)

func TestStunResponseValidation(t *testing.T) {
	manager := NewManager("", "", 0, 0, 0, "")
	endpoint := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 3478}
	manager.stunAddr = endpoint
	var tid [12]byte
	for i := range tid {
		tid[i] = byte(i + 1)
	}
	manager.stunTID = tid
	manager.stunTIDSeen = true

	response := make([]byte, 20)
	response[0], response[1] = 0x01, 0x01
	copy(response[8:20], tid[:])

	if !manager.isStunResponse(endpoint, response) {
		t.Fatal("valid STUN response was rejected")
	}
	if manager.isStunResponse(&net.UDPAddr{IP: endpoint.IP, Port: 3479}, response) {
		t.Fatal("response from a different port was accepted")
	}
	if manager.isStunResponse(&net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: endpoint.Port}, response) {
		t.Fatal("response from a different address was accepted")
	}

	wrongTID := append([]byte(nil), response...)
	wrongTID[8] ^= 0xff
	if manager.isStunResponse(endpoint, wrongTID) {
		t.Fatal("response with a different transaction id was accepted")
	}

	manager.stunTIDSeen = false
	if manager.isStunResponse(endpoint, response) {
		t.Fatal("response without a pending request was accepted")
	}
}
