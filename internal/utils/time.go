// SPDX-License-Identifier: GPL-3.0-or-later

package utils

import "time"

var bootTime = time.Now()

// UnixTime returns the current Unix timestamp in seconds.
func UnixTime() int64 {
	return time.Now().Unix()
}

// BootTime returns a monotonic millisecond counter relative to process start.
// It only needs to be stable within one process; delay messages are echoed by
// peers and interpreted by their original sender.
func BootTime() int64 {
	return time.Since(bootTime).Milliseconds()
}
