// SPDX-License-Identifier: GPL-3.0-or-later

// Command candy is a Go client for the candy networking tool. The server side
// is provided by cacao.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rock339/candy-go/internal/client"
	"github.com/rock339/candy-go/internal/config"
	"github.com/rock339/candy-go/internal/utils"
	"github.com/rock339/candy-go/internal/version"
)

func main() {
	cfg, err := config.Parse(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if cfg.ShowVersion {
		fmt.Println(version.Version)
		return
	}

	utils.SetLogLevel(utils.LevelInfo)
	if cfg.Debug {
		utils.SetLogLevel(utils.LevelDebug)
	}
	utils.SetLogTimestamp(!cfg.NoTimestamp)
	if cfg.LogDir != "" {
		if err := utils.SetupLogFile(cfg.LogDir); err != nil {
			fmt.Fprintf(os.Stderr, "open log file failed: %v\n", err)
			os.Exit(1)
		}
		defer utils.CloseLog()
	}

	utils.Infof("candy-go %s starting", version.Version)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)

	var current atomic.Pointer[client.Client]
	var stopped atomic.Bool

	go func() {
		<-signals
		stopped.Store(true)
		if c := current.Load(); c != nil {
			c.Shutdown()
		}
	}()

	// Persist every newly assigned address. Reconnects may receive a different
	// DHCP lease, and the cached value is used as the expected address on the
	// next start.
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		last := cfg.Expt
		for range ticker.C {
			if stopped.Load() {
				return
			}
			c := current.Load()
			if c == nil {
				continue
			}
			cidr := c.TunCIDR()
			if cidr == "" || cidr == last {
				continue
			}
			if err := utils.SaveTunAddress(cfg.Name, cidr); err != nil {
				utils.Warnf("save latest address failed: %v", err)
				continue
			}
			last = cidr
		}
	}()

	delay := time.Second
	for !stopped.Load() {
		started := time.Now()
		instance := client.New(cfg)
		current.Store(instance)
		// A signal may have arrived between the loop check and Store, in
		// which case the handler saw a nil instance and could not shut it down.
		if stopped.Load() {
			instance.Shutdown()
		}
		instance.Run()
		if stopped.Load() {
			break
		}
		stable := time.Since(started) >= 30*time.Second
		if stable {
			delay = time.Second
		}
		sleep := delay * time.Duration(80+utils.RandomInt(0, 40)) / 100
		utils.Debugf("reconnect in %s", sleep)
		if !stable {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
		if !sleepWithStop(sleep, &stopped) {
			break
		}
	}

	utils.Infof("candy-go stopped")
}

func sleepWithStop(delay time.Duration, stopped *atomic.Bool) bool {
	deadline := time.Now().Add(delay)
	for {
		if stopped.Load() {
			return false
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return true
		}
		step := 200 * time.Millisecond
		if remaining < step {
			step = remaining
		}
		time.Sleep(step)
	}
}
