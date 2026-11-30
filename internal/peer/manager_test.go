// SPDX-License-Identifier: GPL-3.0-or-later

package peer

import (
	"sync"
	"testing"

	"github.com/rock339/candy-go/internal/core"
)

// TestTunStateConcurrent guards the tunAddr/aead state accessed by the message
// loop and the tick/poll loops.
func TestTunStateConcurrent(t *testing.T) {
	manager := NewManager("password", "", 0, 0, 0, "")
	address, err := core.ParseAddress("10.0.0.1/24")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			if err := manager.handleTunAddr([]byte(address.ToCIDR())); err != nil {
				t.Errorf("handleTunAddr: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			if got := manager.getTunIP().String(); got != "10.0.0.1" && got != "0.0.0.0" {
				t.Errorf("getTunIP = %s", got)
				return
			}
		}
	}()
	wg.Wait()
}
