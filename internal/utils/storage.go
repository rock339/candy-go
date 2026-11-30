// SPDX-License-Identifier: GPL-3.0-or-later

package utils

import (
	"os"
	"path/filepath"
	"strings"
)

// vmacSize is the number of hexadecimal characters stored for a virtual MAC.
const vmacSize = 16

// storageRoot is the candy state directory used by the original Linux client.
const storageRoot = "/var/lib/candy"

// StorageDirectory returns the candy state directory, optionally joined with
// subdir.
func StorageDirectory(subdir string) string {
	if subdir == "" {
		return storageRoot
	}
	return filepath.Join(storageRoot, subdir)
}

func stateName(name string) string {
	if name == "" {
		return "__noname__"
	}
	return name
}

// SaveTunAddress persists the last address assigned by the server.
func SaveTunAddress(name, cidr string) error {
	path := filepath.Join(StorageDirectory("address"), stateName(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(cidr), 0o644)
}

// LoadTunAddress returns the last address assigned by the server, or
// "0.0.0.0/0" when nothing has been cached yet.
func LoadTunAddress(name string) string {
	path := filepath.Join(StorageDirectory("address"), stateName(name))
	data, err := os.ReadFile(path)
	if err != nil {
		return "0.0.0.0/0"
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "0.0.0.0/0"
	}
	return value
}

func vmacPath(name string) string {
	return filepath.Join(StorageDirectory("vmac"), stateName(name))
}

func loadVMAC(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	value := strings.TrimSpace(string(data))
	if value == "" || !isHex(value) {
		return ""
	}
	if len(value) > vmacSize {
		value = value[:vmacSize]
	}
	if len(value) < vmacSize {
		value = strings.Repeat("0", vmacSize-len(value)) + value
	}
	return strings.ToLower(value)
}

func isHex(value string) bool {
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return len(value) > 0
}

// CreateVMAC returns a fresh 16 character hexadecimal virtual MAC.
func CreateVMAC() string {
	return RandomHexString(vmacSize)
}

// VirtualMAC returns the persistent virtual MAC for name. It prefers a
// name-specific file and falls back to a global one, generating and storing a
// new value on first use like the original client.
func VirtualMAC(name string) string {
	if name != "" {
		if vmac := loadVMAC(vmacPath(name)); vmac != "" {
			return vmac
		}
	}
	if vmac := loadVMAC(vmacPath("")); vmac != "" {
		return vmac
	}
	vmac := CreateVMAC()
	path := vmacPath("")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
		_ = os.WriteFile(path, []byte(vmac), 0o644)
	}
	return vmac
}
