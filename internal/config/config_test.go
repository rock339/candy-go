// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestApplyFile(t *testing.T) {
	content := `
# comment
mode = "client"
websocket = "wss://example.com/user"
password = "secret"
strict = true
mtu = 1300
route = 5
connections = 2
discovery = 60
logdir = /var/log/candy
storage = /var/lib/candy
unknown = value
`
	path := filepath.Join(t.TempDir(), "candy.cfg")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := defaults()
	if err := applyFile(&cfg, path); err != nil {
		t.Fatalf("applyFile: %v", err)
	}

	if cfg.Mode != "client" {
		t.Fatalf("mode = %q", cfg.Mode)
	}
	if cfg.WebSocket != "wss://example.com/user" {
		t.Fatalf("websocket = %q", cfg.WebSocket)
	}
	if cfg.Password != "secret" || !cfg.Strict {
		t.Fatalf("password/strict mismatch: %q %v", cfg.Password, cfg.Strict)
	}
	if cfg.MTU != 1300 || cfg.RouteCost != 5 || cfg.Connections != 2 || cfg.Discovery != 60 {
		t.Fatalf("integer options mismatch: %+v", cfg)
	}
	if cfg.LogDir != "/var/log/candy" {
		t.Fatalf("logdir = %q", cfg.LogDir)
	}
}

func TestFindConfigPath(t *testing.T) {
	cases := [][]string{
		{"-c", "/tmp/a.cfg"},
		{"--config", "/tmp/a.cfg"},
		{"-config", "/tmp/a.cfg"},
		{"--config=/tmp/a.cfg"},
		{"-config=/tmp/a.cfg"},
		{"-c=/tmp/a.cfg"},
	}
	for _, args := range cases {
		if got := findConfigPath(args); got != "/tmp/a.cfg" {
			t.Fatalf("findConfigPath(%v) = %q", args, got)
		}
	}
	if got := findConfigPath([]string{"-w", "ws://x"}); got != "" {
		t.Fatalf("unexpected path: %q", got)
	}
	// A password value that looks like a config option must not be treated as
	// the configuration file path.
	for _, args := range [][]string{
		{"-p", "-config=/tmp/x"},
		{"--password", "-c=/tmp/x"},
		{"-p", "--config=/tmp/x"},
	} {
		if got := findConfigPath(args); got != "" {
			t.Fatalf("findConfigPath(%v) = %q, want empty", args, got)
		}
	}
}

func TestParseRejectsInvalidTun(t *testing.T) {
	cfg, err := Parse([]string{"-w", "ws://example.com", "-t", "not-a-cidr"})
	if err == nil {
		t.Fatalf("expected error, got tun=%q", cfg.Tun)
	}
}

func TestInvalidInteger(t *testing.T) {
	cfg := defaults()
	if err := applyKey(&cfg, "mtu", "not-a-number"); err == nil {
		t.Fatal("expected error for invalid integer")
	}
}

func TestUnquote(t *testing.T) {
	if got := unquote(`"value"`); got != "value" {
		t.Fatalf("unquote = %q", got)
	}
	if got := unquote(`value`); got != "value" {
		t.Fatalf("unquote = %q", got)
	}
}
