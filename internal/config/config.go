// SPDX-License-Identifier: GPL-3.0-or-later

// Package config parses command line arguments and the key=value configuration
// file. Command line values override file values, matching the original client.
package config

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/rock339/candy-go/internal/core"
	"github.com/rock339/candy-go/internal/utils"
)

// Config is the fully resolved client configuration.
type Config struct {
	Mode        string
	WebSocket   string
	Password    string
	Debug       bool
	NoTimestamp bool
	LogDir      string

	Name        string
	Tun         string
	Strict      bool
	Stun        string
	Localhost   string
	Discovery   int
	RouteCost   int
	Port        int
	MTU         int
	Connections int
	InsecureTLS bool
	CAFile      string

	// VMAC and Expt are derived from the persistent state directory.
	VMAC string
	Expt string

	ShowVersion bool
}

func defaults() Config {
	return Config{
		Mode:        "client",
		MTU:         1400,
		Connections: 1,
	}
}

// Parse resolves configuration from args. The config file is read first, then
// command line flags are applied on top of it.
func Parse(args []string) (Config, error) {
	cfg := defaults()

	if path := findConfigPath(args); path != "" {
		if err := applyFile(&cfg, path); err != nil {
			return cfg, err
		}
	}

	fs := flag.NewFlagSet("candy", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.String("config", "", "configuration file path")
	fs.String("c", "", "configuration file path (shorthand)")
	fs.StringVar(&cfg.Mode, "mode", cfg.Mode, "working mode, only \"client\" is supported")
	fs.StringVar(&cfg.Mode, "m", cfg.Mode, "working mode (shorthand)")
	fs.StringVar(&cfg.WebSocket, "websocket", cfg.WebSocket, "WebSocket signaling address (ws:// or wss://)")
	fs.StringVar(&cfg.WebSocket, "w", cfg.WebSocket, "WebSocket signaling address (shorthand)")
	fs.StringVar(&cfg.Password, "password", cfg.Password, "shared password used for authentication and P2P encryption")
	fs.StringVar(&cfg.Password, "p", cfg.Password, "shared password (shorthand)")
	fs.StringVar(&cfg.Name, "name", cfg.Name, "TUN interface name suffix")
	fs.StringVar(&cfg.Name, "n", cfg.Name, "TUN interface name suffix (shorthand)")
	fs.StringVar(&cfg.Tun, "tun", cfg.Tun, "static TUN address in CIDR notation; omit to request a DHCP address")
	fs.StringVar(&cfg.Tun, "t", cfg.Tun, "static TUN address (shorthand)")
	fs.BoolVar(&cfg.Strict, "strict", cfg.Strict, "drop packets whose source or destination is outside the TUN network")
	fs.StringVar(&cfg.Stun, "stun", cfg.Stun, "STUN server URI used for NAT traversal")
	fs.StringVar(&cfg.Stun, "s", cfg.Stun, "STUN server URI (shorthand)")
	fs.IntVar(&cfg.Port, "port", cfg.Port, "local UDP port used for P2P, 0 lets the OS choose")
	fs.IntVar(&cfg.Connections, "connections", cfg.Connections, "WebSocket connection count (1-8)")
	fs.IntVar(&cfg.MTU, "mtu", cfg.MTU, "TUN interface MTU")
	fs.IntVar(&cfg.RouteCost, "route", cfg.RouteCost, "relay routing cost (0 disables relaying)")
	fs.IntVar(&cfg.RouteCost, "r", cfg.RouteCost, "relay routing cost (shorthand)")
	fs.IntVar(&cfg.Discovery, "discovery", cfg.Discovery, "periodic P2P discovery interval in seconds, 0 disables it")
	fs.StringVar(&cfg.Localhost, "localhost", cfg.Localhost, "local IPv4 address used for peering")
	fs.BoolVar(&cfg.InsecureTLS, "insecure", cfg.InsecureTLS, "skip TLS certificate verification for wss://")
	fs.StringVar(&cfg.CAFile, "ca", cfg.CAFile, "PEM CA bundle used to verify wss:// servers")
	fs.BoolVar(&cfg.NoTimestamp, "no-timestamp", cfg.NoTimestamp, "omit timestamps from log lines")
	fs.BoolVar(&cfg.Debug, "debug", cfg.Debug, "enable debug logging")
	fs.StringVar(&cfg.LogDir, "logdir", cfg.LogDir, "write logs to <dir>/app.log instead of stderr")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "print version and exit")
	fs.BoolVar(&cfg.ShowVersion, "v", false, "print version and exit (shorthand)")

	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "candy-go - a Go client for the candy networking tool\n\n")
		fmt.Fprintf(fs.Output(), "Usage: candy [options]\n\n")
		fmt.Fprintf(fs.Output(), "The server side is provided by cacao (https://github.com/lanthora/cacao).\n\n")
		fmt.Fprintf(fs.Output(), "Options:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}

	if cfg.ShowVersion {
		return cfg, nil
	}

	if cfg.Mode == "server" {
		return cfg, errors.New("server mode is not part of candy-go; deploy cacao instead")
	}
	if cfg.Mode != "client" {
		fs.Usage()
		return cfg, fmt.Errorf("unsupported mode: %q", cfg.Mode)
	}
	if cfg.WebSocket == "" {
		fs.Usage()
		return cfg, errors.New("websocket address is required")
	}
	if cfg.Tun != "" {
		if _, err := core.ParseAddress(cfg.Tun); err != nil {
			return cfg, fmt.Errorf("invalid tun address %q: %w", cfg.Tun, err)
		}
	}

	cfg.VMAC = utils.VirtualMAC(cfg.Name)
	cfg.Expt = utils.LoadTunAddress(cfg.Name)
	return cfg, nil
}

func findConfigPath(args []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-c" || arg == "--config" || arg == "-config":
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case strings.HasPrefix(arg, "--config="):
			return strings.TrimPrefix(arg, "--config=")
		case strings.HasPrefix(arg, "-config="):
			return strings.TrimPrefix(arg, "-config=")
		case strings.HasPrefix(arg, "-c="):
			return strings.TrimPrefix(arg, "-c=")
		}
		// Skip the value of a preceding option so that a value which happens
		// to look like -c=... or -config=... is not mistaken for the path.
		if flagTakesValue(arg) {
			i++
		}
	}
	return ""
}

// flagTakesValue reports whether arg is an option that consumes the next
// command line argument as its value.
func flagTakesValue(arg string) bool {
	switch arg {
	case "-m", "--mode", "-w", "--websocket", "-p", "--password",
		"-n", "--name", "-t", "--tun", "-s", "--stun", "--port",
		"--connections", "--mtu", "-r", "--route", "--discovery",
		"--localhost", "--ca", "-ca", "--logdir":
		return true
	}
	return false
}

func applyFile(cfg *Config, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config file %q: %w", path, err)
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimRight(line, " \t;")
		delimiter := strings.IndexByte(line, '=')
		if delimiter < 0 {
			continue
		}
		key := strings.TrimSpace(line[:delimiter])
		value := unquote(strings.TrimSpace(line[delimiter+1:]))
		if err := applyKey(cfg, key, value); err != nil {
			return err
		}
	}
	return nil
}

func unquote(value string) string {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		return value[1 : len(value)-1]
	}
	return value
}

func applyKey(cfg *Config, key, value string) error {
	parseInt := func() (int, error) {
		number, err := strconv.Atoi(value)
		if err != nil {
			return 0, fmt.Errorf("invalid integer for %s: %q", key, value)
		}
		return number, nil
	}

	switch key {
	case "mode":
		cfg.Mode = value
	case "websocket":
		cfg.WebSocket = value
	case "password":
		cfg.Password = value
	case "debug":
		cfg.Debug = value == "true"
	case "dhcp", "sdwan":
		// Server-side options handled by cacao; accepted for compatibility.
	case "tun":
		cfg.Tun = value
	case "strict":
		cfg.Strict = value == "true"
	case "stun":
		cfg.Stun = value
	case "name":
		cfg.Name = value
	case "logdir":
		cfg.LogDir = value
	case "storage":
		// The state directory is fixed at /var/lib/candy.
		if value != "/var/lib/candy" {
			utils.Warnf("storage is fixed at /var/lib/candy, ignoring %q", value)
		}
	case "localhost":
		cfg.Localhost = value
	case "insecure":
		cfg.InsecureTLS = value == "true"
	case "ca":
		cfg.CAFile = value
	case "discovery":
		number, err := parseInt()
		if err != nil {
			return err
		}
		cfg.Discovery = number
	case "route":
		number, err := parseInt()
		if err != nil {
			return err
		}
		cfg.RouteCost = number
	case "port":
		number, err := parseInt()
		if err != nil {
			return err
		}
		cfg.Port = number
	case "connections":
		number, err := parseInt()
		if err != nil {
			return err
		}
		cfg.Connections = number
	case "mtu":
		number, err := parseInt()
		if err != nil {
			return err
		}
		cfg.MTU = number
	default:
		utils.Warnf("unknown config: %s=%s", key, value)
	}
	return nil
}
