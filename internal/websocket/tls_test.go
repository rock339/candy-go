// SPDX-License-Identifier: GPL-3.0-or-later

package websocket

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTLSConfigVerifiesByDefault(t *testing.T) {
	client := NewClient("", "", "wss://example.com", 1, "", "", "", false, "")
	config, err := client.tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.InsecureSkipVerify {
		t.Fatal("certificate verification must be enabled by default")
	}
}

func TestTLSConfigInsecureOptOut(t *testing.T) {
	client := NewClient("", "", "wss://example.com", 1, "", "", "", true, "")
	config, err := client.tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !config.InsecureSkipVerify {
		t.Fatal("--insecure must disable certificate verification")
	}
}

func TestTLSConfigIgnoresCAForPlainWebSocket(t *testing.T) {
	client := NewClient("", "", "ws://example.com", 1, "", "", "", false, filepath.Join(t.TempDir(), "missing.pem"))
	if _, err := client.tlsConfig(); err != nil {
		t.Fatalf("ws:// must not require a CA file: %v", err)
	}
}

func TestTLSConfigCustomCA(t *testing.T) {
	client := NewClient("", "", "wss://example.com", 1, "", "", "", false, filepath.Join(t.TempDir(), "missing.pem"))
	if _, err := client.tlsConfig(); err == nil {
		t.Fatal("missing ca file must return an error")
	}

	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	client = NewClient("", "", "wss://example.com", 1, "", "", "", false, path)
	if _, err := client.tlsConfig(); err == nil {
		t.Fatal("invalid ca file must return an error")
	}
}
