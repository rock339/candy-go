// SPDX-License-Identifier: GPL-3.0-or-later

package websocket

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/rock339/candy-go/internal/core"
	"github.com/rock339/candy-go/internal/utils"
	"github.com/rock339/candy-go/internal/version"
)

const (
	controlIdleTimeout = 30 * time.Second
	controlPingIdle    = 15 * time.Second
	writeTimeout       = 3 * time.Second
	// maxFrameSize bounds incoming WebSocket frames. Relayed IPv4 packets are
	// small, while route batches can be larger; 1 MiB is a safe upper bound.
	maxFrameSize = 1 << 20
)

// Client owns the control WebSocket connection and the optional relay data
// connections of one candy client instance.
type Client struct {
	name        string
	password    string
	uri         string
	exptCidr    string
	vmac        string
	connections int
	insecureTLS bool
	caFile      string

	mu                sync.Mutex
	conn              *websocket.Conn
	connClosed        bool
	tunCidr           string
	supervisorStarted bool

	host        core.Host
	relay       *relay
	sendMu      sync.Mutex
	lastActive  atomic.Int64
	pingPayload string

	exptMu        sync.Mutex
	exptTimestamp int64
	exptHash      [32]byte
	exptPending   bool

	wg        sync.WaitGroup
	closeOnce sync.Once
}

// NewClient creates a WebSocket client. exptCidr is the last address assigned
// by the server (or 0.0.0.0/0) used when requesting a DHCP address.
func NewClient(name, password, uri string, connections int, tunCidr, exptCidr, vmac string, insecureTLS bool, caFile string) *Client {
	if connections < 1 {
		connections = 1
	}
	if connections > 8 {
		connections = 8
	}
	return &Client{
		name:        name,
		password:    password,
		uri:         uri,
		exptCidr:    exptCidr,
		vmac:        vmac,
		connections: connections,
		tunCidr:     tunCidr,
		insecureTLS: insecureTLS,
		caFile:      caFile,
		relay:       newRelay(),
	}
}

// clientOS is reported to the server in the WebSocket ping payload.
const clientOS = "linux"

func (c *Client) tlsConfig() (*tls.Config, error) {
	config := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: c.insecureTLS,
	}
	if !strings.HasPrefix(strings.ToLower(c.uri), "wss://") || c.insecureTLS || c.caFile == "" {
		return config, nil
	}
	pem, err := os.ReadFile(c.caFile)
	if err != nil {
		return nil, fmt.Errorf("read ca file %q: %w", c.caFile, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("ca file %q contains no PEM certificates", c.caFile)
	}
	config.RootCAs = pool
	return config, nil
}

func (c *Client) dial() (*websocket.Conn, error) {
	tlsConfig, err := c.tlsConfig()
	if err != nil {
		return nil, err
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: 5 * time.Second,
		TLSClientConfig:  tlsConfig,
	}
	conn, _, err := dialer.Dial(c.uri, nil)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// Run connects to the server, performs the initial handshake and starts the
// control loops. It returns once the connection has been established or an
// error occurred.
func (c *Client) Run(host core.Host) error {
	c.host = host

	conn, err := c.dial()
	if err != nil {
		return fmt.Errorf("websocket connect failed: %w", err)
	}
	conn.SetReadLimit(maxFrameSize)
	c.sendMu.Lock()
	if c.connClosed || !c.host.Running() {
		c.sendMu.Unlock()
		_ = conn.Close()
		return nil
	}
	c.conn = conn
	c.sendMu.Unlock()

	now := time.Now().UnixMilli()
	c.lastActive.Store(now)
	c.pingPayload = fmt.Sprintf("candy::%s::%s::%s", clientOS, version.Version, utils.HostnameUTF8())

	conn.SetPongHandler(func(string) error {
		c.lastActive.Store(time.Now().UnixMilli())
		return nil
	})
	conn.SetPingHandler(func(appData string) error {
		c.lastActive.Store(time.Now().UnixMilli())
		return conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(writeTimeout))
	})

	c.sendFrame(NewVMac(c.vmac, c.password, utils.UnixTime()))
	if c.getTunCidr() == "" {
		c.sendExptTun()
	} else {
		c.sendAuth()
	}

	c.wg.Add(3)
	go c.msgLoop()
	go c.readLoop(conn)
	go c.keepAlive()
	return nil
}

// Wait blocks until all WebSocket goroutines have exited.
func (c *Client) Wait() {
	c.wg.Wait()
}

// Close closes the control and data connections and stops all loops.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		c.relay.closeAll()
		c.sendMu.Lock()
		c.connClosed = true
		conn := c.conn
		c.conn = nil
		c.sendMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
	})
}

// TunCIDR returns the address currently assigned to the TUN interface.
func (c *Client) TunCIDR() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tunCidr
}

func (c *Client) getTunCidr() string {
	return c.TunCIDR()
}

func (c *Client) setTunCidr(cidr string) {
	c.mu.Lock()
	c.tunCidr = cidr
	c.mu.Unlock()
}

func (c *Client) msgLoop() {
	defer c.wg.Done()
	for c.host.Running() {
		msg := c.host.WsMsgQueue().Read()
		switch msg.Kind {
		case core.MsgTimeout:
		case core.MsgPacket:
			c.handlePacket(msg.Data)
		case core.MsgPubInfo:
			c.handlePubInfo(msg.Info)
		case core.MsgDiscovery:
			c.sendDiscovery(core.MustIP4("255.255.255.255"))
		default:
			utils.Warnf("unexpected websocket message type: %d", int(msg.Kind))
		}
	}
}

func (c *Client) readLoop(conn *websocket.Conn) {
	defer c.wg.Done()
	defer func() {
		c.Close()
		if c.host.Running() {
			c.host.Shutdown()
		}
	}()
	for c.host.Running() {
		messageType, buffer, err := conn.ReadMessage()
		if err != nil {
			utils.Debugf("websocket read failed: %v", err)
			return
		}
		c.lastActive.Store(time.Now().UnixMilli())
		if messageType != websocket.BinaryMessage {
			continue
		}
		c.handleMessage(buffer)
	}
}

func (c *Client) keepAlive() {
	defer c.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for c.host.Running() {
		<-ticker.C
		now := time.Now().UnixMilli()
		if now-c.lastActive.Load() > controlIdleTimeout.Milliseconds() {
			utils.Warnf("websocket pong timeout")
			c.Close()
			return
		}
		// Retry the keepalive ping every tick while the control connection is
		// idle, matching the original client. A single lost ping must not cause
		// a disconnect.
		if now-c.lastActive.Load() > controlPingIdle.Milliseconds() {
			c.sendPing()
		}
	}
}

func (c *Client) sendPing() {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	conn := c.conn
	if conn == nil {
		return
	}
	if err := conn.WriteControl(websocket.PingMessage, []byte(c.pingPayload), time.Now().Add(writeTimeout)); err != nil {
		utils.Warnf("websocket ping failed: %v", err)
	}
}

func (c *Client) sendFrame(buffer []byte) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	conn := c.conn
	if conn == nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if err := conn.WriteMessage(websocket.BinaryMessage, buffer); err != nil {
		utils.Warnf("websocket send frame failed: %v", err)
	}
}

func (c *Client) handleMessage(buffer []byte) {
	if len(buffer) == 0 {
		return
	}
	switch buffer[0] {
	case KindMulti:
		c.handleMulti(buffer)
	case KindForward:
		c.handleForward(buffer)
	case KindExptTun:
		c.handleExptTun(buffer)
	case KindUDP4Conn:
		c.handleUDP4Conn(buffer)
	case KindDiscovery:
		c.handleDiscovery(buffer)
	case KindRoute:
		c.handleRoute(buffer)
	case KindGeneral:
		c.handleGeneral(buffer)
	default:
		utils.Debugf("unknown websocket message kind: %d", buffer[0])
	}
}

func (c *Client) handlePacket(packet []byte) {
	frame := make([]byte, 1+len(packet))
	frame[0] = KindForward
	copy(frame[1:], packet)
	if c.relay.connections.Load() > 0 {
		c.relay.queue.Write(core.Msg{Kind: core.MsgPacket, Data: frame}, 1024)
		return
	}
	c.sendFrame(frame)
}

func (c *Client) handlePubInfo(info core.PubInfo) {
	src := c.host.Address()
	if info.Local {
		c.sendFrame(NewConnLocal(src, info.Dst, info.IP, info.Port))
		return
	}
	c.sendFrame(NewConn(info.Src, info.Dst, info.IP, info.Port))
}

func (c *Client) handleForward(buffer []byte) {
	if len(buffer) < forwardLen {
		utils.Warnf("invalid forward message: %s", utils.ToHex(buffer))
		return
	}
	packet := buffer[1:]
	src, ok := core.PacketSrc(packet)
	if !ok {
		return
	}
	c.host.PeerMsgQueue().Write(core.Msg{Kind: core.MsgTryP2P, Data: []byte(src.String())}, 0)
	c.host.TunMsgQueue().Write(core.Msg{Kind: core.MsgPacket, Data: packet}, 0)
}

func (c *Client) handleExptTun(buffer []byte) {
	msg, ok := ParseExptTun(buffer)
	if !ok {
		utils.Warnf("invalid expt tun message: %s", utils.ToHex(buffer))
		return
	}
	if !c.acceptExptTun(msg) {
		utils.Warnf("unexpected expt tun message: %s", utils.ToHex(buffer))
		return
	}
	address, err := core.ParseAddress(msg.CIDR)
	if err != nil {
		utils.Warnf("invalid expt tun cidr: %v", err)
		return
	}
	c.setTunCidr(address.ToCIDR())
	c.sendAuth()
}

func (c *Client) handleUDP4Conn(buffer []byte) {
	info, ok := ParseConn(buffer)
	if !ok {
		utils.Warnf("invalid udp4conn message: %s", utils.ToHex(buffer))
		return
	}
	c.host.PeerMsgQueue().Write(core.Msg{Kind: core.MsgPubInfo, Info: info}, 0)
}

func (c *Client) handleDiscovery(buffer []byte) {
	src, dst, ok := ParseDiscovery(buffer)
	if !ok {
		utils.Warnf("invalid discovery message: %s", utils.ToHex(buffer))
		return
	}
	if dst == core.MustIP4("255.255.255.255") {
		c.sendDiscovery(src)
	}
	c.host.PeerMsgQueue().Write(core.Msg{Kind: core.MsgTryP2P, Data: []byte(src.String())}, 0)
}

func (c *Client) handleRoute(buffer []byte) {
	entries, ok := ParseRoute(buffer)
	if !ok {
		utils.Warnf("invalid route message: %s", utils.ToHex(buffer))
		return
	}
	for _, entry := range entries {
		c.host.TunMsgQueue().Write(core.Msg{Kind: core.MsgSysRt, Data: entry.Encode()}, 0)
		c.host.PeerMsgQueue().Write(core.Msg{Kind: core.MsgSysRt}, 0)
	}
}

func (c *Client) handleGeneral(buffer []byte) {
	info, ok := ParseConnLocal(buffer)
	if !ok {
		utils.Warnf("invalid local udp4conn message: %s", utils.ToHex(buffer))
		return
	}
	c.host.PeerMsgQueue().Write(core.Msg{Kind: core.MsgPubInfo, Info: info}, 0)
}

func (c *Client) sendAuth() {
	address, err := core.ParseAddress(c.getTunCidr())
	if err != nil {
		utils.Warnf("invalid tun cidr: %v", err)
		return
	}
	c.sendFrame(NewAuth(address.Host, c.password, utils.UnixTime()))
	c.host.TunMsgQueue().Write(core.Msg{Kind: core.MsgTunAddr, Data: []byte(address.ToCIDR())}, 0)
	c.host.PeerMsgQueue().Write(core.Msg{Kind: core.MsgTunAddr, Data: []byte(address.ToCIDR())}, 0)
	c.sendPing()
	if c.connections > 1 {
		c.sendFrame(NewMulti(uint8(c.connections - 1)))
	}
}

func (c *Client) sendExptTun() {
	address, err := core.ParseAddress(c.exptCidr)
	if err != nil {
		utils.Warnf("invalid expected tun cidr: %v", err)
		address = core.Address{}
	}
	timestamp := utils.UnixTime()
	request := NewExptTun(address.ToCIDR(), c.password, timestamp)

	c.exptMu.Lock()
	c.exptTimestamp = timestamp
	copy(c.exptHash[:], request[41:])
	c.exptPending = true
	c.exptMu.Unlock()

	c.sendFrame(request)
}

// acceptExptTun verifies that a DHCP/expected-address response belongs to the
// request sent by this client. cacao echoes the request timestamp and password
// hash, so a response for another request, or a forged one without the shared
// password, is rejected.
func (c *Client) acceptExptTun(msg ParsedExptTun) bool {
	c.exptMu.Lock()
	defer c.exptMu.Unlock()
	if !c.exptPending || msg.Timestamp != c.exptTimestamp || msg.Hash != c.exptHash {
		return false
	}
	c.exptPending = false
	return true
}

func (c *Client) sendDiscovery(dst core.IP4) {
	address, err := core.ParseAddress(c.getTunCidr())
	if err != nil {
		return
	}
	c.sendFrame(NewDiscovery(address.Host, dst))
}

func (c *Client) handleMulti(buffer []byte) {
	if len(buffer) != multiLen {
		return
	}
	c.mu.Lock()
	if c.connections == 1 || c.supervisorStarted {
		c.mu.Unlock()
		return
	}
	target := int(buffer[1])
	if target > c.connections-1 {
		target = c.connections - 1
	}
	if target <= 0 {
		c.mu.Unlock()
		return
	}
	c.supervisorStarted = true
	c.wg.Add(target)
	c.mu.Unlock()

	for i := 0; i < target; i++ {
		join := append([]byte(nil), buffer...)
		go c.dataLoop(join)
	}
}

func (c *Client) dataLoop(join []byte) {
	defer c.wg.Done()
	join[0] = KindJoin
	delay := 0
	failures := 0
	for c.relay.running.Load() && c.host.Running() {
		begin := time.Now()
		joined := c.connectData(join)
		if !c.relay.running.Load() || !c.host.Running() {
			return
		}
		if joined && time.Since(begin) > 5*time.Second {
			delay = 0
			failures = 0
			continue
		}
		failures++
		if delay == 0 {
			delay = 1000
		} else {
			delay *= 2
		}
		maxDelay := 30000
		if failures > 5 {
			maxDelay = 300000
		}
		if delay > maxDelay {
			delay = maxDelay
		}
		sleepMs := delay * utils.RandomInt(80, 120) / 100
		utils.Debugf("data websocket reconnect in %d ms", sleepMs)
		for slept := 0; slept < sleepMs; slept += 100 {
			if !c.relay.running.Load() || !c.host.Running() {
				return
			}
			step := 100
			if sleepMs-slept < step {
				step = sleepMs - slept
			}
			time.Sleep(time.Duration(step) * time.Millisecond)
		}
	}
}

func (c *Client) connectData(join []byte) bool {
	conn, err := c.dial()
	if err != nil {
		return false
	}
	conn.SetReadLimit(maxFrameSize)
	if !c.relay.running.Load() || !c.host.Running() {
		_ = conn.Close()
		return false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if err := conn.WriteMessage(websocket.BinaryMessage, join); err != nil {
		_ = conn.Close()
		return false
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	messageType, response, err := conn.ReadMessage()
	if err != nil || messageType != websocket.BinaryMessage || !bytes.Equal(response, join) {
		_ = conn.Close()
		return false
	}
	c.relay.run(conn, func(packet []byte) {
		c.handleForward(packet)
	}, c.host.Running)
	return true
}
