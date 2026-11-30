// SPDX-License-Identifier: GPL-3.0-or-later

package utils

import (
	"os"
	"strings"
	"unicode/utf8"
)

// maxHostnameBytes keeps the WebSocket ping payload within the 125 byte control
// frame limit while leaving room for the candy metadata prefix.
const maxHostnameBytes = 63

// HostnameUTF8 returns the local hostname as valid UTF-8, truncated on a
// character boundary. Invalid bytes are replaced with U+FFFD.
func HostnameUTF8() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	name = strings.ToValidUTF8(name, "\uFFFD")
	if len(name) <= maxHostnameBytes {
		return name
	}
	cut := maxHostnameBytes
	for cut > 0 && !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut]
}
