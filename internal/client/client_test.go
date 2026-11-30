// SPDX-License-Identifier: GPL-3.0-or-later

package client

import (
	"testing"
	"time"

	"github.com/rock339/candy-go/internal/config"
)

// TestRunAfterShutdown ensures a signal arriving before Run cannot resurrect
// the client.
func TestRunAfterShutdown(t *testing.T) {
	instance := New(config.Config{
		Mode:        "client",
		WebSocket:   "ws://127.0.0.1:1",
		Connections: 1,
		MTU:         1400,
	})
	instance.Shutdown()

	done := make(chan struct{})
	go func() {
		instance.Run()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run blocked after Shutdown")
	}
}
