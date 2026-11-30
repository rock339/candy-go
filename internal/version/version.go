// SPDX-License-Identifier: GPL-3.0-or-later

// Package version exposes build metadata shared by the CLI and protocol
// messages.
package version

// Version is the release version of this client. It is a variable so packagers
// can inject a version at build time:
//
//	go build -ldflags "-X github.com/rock339/candy-go/internal/version.Version=0.1.5"
var Version = "0.1.5"
