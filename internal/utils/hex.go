// SPDX-License-Identifier: GPL-3.0-or-later

package utils

import (
	"fmt"
	"strings"
)

// ToHex returns the lowercase hexadecimal representation of data.
func ToHex(data []byte) string {
	var builder strings.Builder
	builder.Grow(len(data) * 2)
	for _, b := range data {
		fmt.Fprintf(&builder, "%02x", b)
	}
	return builder.String()
}
