// SPDX-License-Identifier: GPL-3.0-or-later

// Package client wires the WebSocket, peer and TUN modules together into one
// candy client instance.
package client

import (
	"sync"
	"sync/atomic"

	"github.com/rock339/candy-go/internal/config"
	"github.com/rock339/candy-go/internal/core"
	"github.com/rock339/candy-go/internal/peer"
	"github.com/rock339/candy-go/internal/tun"
	"github.com/rock339/candy-go/internal/utils"
	"github.com/rock339/candy-go/internal/websocket"
)

// Client is a single client instance. The CLI creates a new instance for every
// reconnection attempt, mirroring the original implementation.
type Client struct {
	running atomic.Bool
	closed  atomic.Bool
	once    sync.Once

	tunQueue  *core.MsgQueue
	peerQueue *core.MsgQueue
	wsQueue   *core.MsgQueue

	tun  *tun.Tun
	peer *peer.Manager
	ws   *websocket.Client
}

// New builds a client from configuration.
func New(cfg config.Config) *Client {
	c := &Client{
		tunQueue:  core.NewMsgQueue(),
		peerQueue: core.NewMsgQueue(),
		wsQueue:   core.NewMsgQueue(),
	}
	c.tun = tun.New(cfg.Name, cfg.MTU, cfg.Strict)
	c.peer = peer.NewManager(cfg.Password, cfg.Stun, cfg.Discovery, cfg.RouteCost, cfg.Port, cfg.Localhost)
	c.ws = websocket.NewClient(cfg.Name, cfg.Password, cfg.WebSocket, cfg.Connections, cfg.Tun, cfg.Expt, cfg.VMAC, cfg.InsecureTLS, cfg.CAFile)
	return c
}

// Running reports whether the client should keep running.
func (c *Client) Running() bool { return c.running.Load() }

// Shutdown stops all modules and closes their sockets.
func (c *Client) Shutdown() {
	c.once.Do(func() {
		c.closed.Store(true)
		c.running.Store(false)
		c.ws.Close()
		c.peer.Close()
		c.tun.CloseDevice()
	})
}

// TunMsgQueue returns the queue feeding the TUN module.
func (c *Client) TunMsgQueue() *core.MsgQueue { return c.tunQueue }

// PeerMsgQueue returns the queue feeding the peer module.
func (c *Client) PeerMsgQueue() *core.MsgQueue { return c.peerQueue }

// WsMsgQueue returns the queue feeding the WebSocket module.
func (c *Client) WsMsgQueue() *core.MsgQueue { return c.wsQueue }

// Address returns the current TUN IPv4 address.
func (c *Client) Address() core.IP4 { return c.tun.GetIP() }

// TunCIDR returns the CIDR assigned to the TUN interface.
func (c *Client) TunCIDR() string { return c.ws.TunCIDR() }

// Run starts the client and blocks until the connection is closed.
func (c *Client) Run() {
	c.running.Store(true)
	if c.closed.Load() {
		c.running.Store(false)
		return
	}

	if err := c.ws.Run(c); err != nil {
		utils.Errorf("websocket client connect failed: %v", err)
		c.Shutdown()
		c.ws.Wait()
		return
	}
	if !c.running.Load() {
		c.ws.Wait()
		return
	}
	if err := c.tun.Run(c); err != nil {
		utils.Errorf("tun init failed: %v", err)
		c.Shutdown()
		c.ws.Wait()
		c.tun.Wait()
		return
	}
	if err := c.peer.Run(c); err != nil {
		utils.Errorf("peer init failed: %v", err)
		c.Shutdown()
		c.ws.Wait()
		c.tun.Wait()
		c.peer.Wait()
		return
	}

	c.ws.Wait()
	c.tun.Wait()
	c.peer.Wait()

	c.tunQueue.Clear()
	c.peerQueue.Clear()
	c.wsQueue.Clear()
}
