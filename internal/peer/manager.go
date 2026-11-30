// SPDX-License-Identifier: GPL-3.0-or-later

package peer

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rock339/candy-go/internal/core"
	"github.com/rock339/candy-go/internal/utils"
)

var (
	errNoEndpoint        = errors.New("no peer endpoint")
	errShortWrite        = errors.New("short udp write")
	errInvalidCiphertext = errors.New("invalid ciphertext")
	errNoRoute           = errors.New("no route")
	errPeerNotFound      = errors.New("peer not found")
)

// deriveKey reproduces the original key derivation: SHA-256 over the password
// followed by the tunnel address in reversed byte order.
func deriveKey(password string, ip core.IP4) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(password))
	_, _ = h.Write([]byte{ip[3], ip[2], ip[1], ip[0]})
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

func newGCM(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// PeerRouteEntry is a next-hop route learned through delay measurements.
type PeerRouteEntry struct {
	Dst  core.IP4
	Next core.IP4
	Rtt  int32
}

// Manager owns the UDP socket, STUN client, peer table and relay route table.
type Manager struct {
	password          string
	listenPort        int
	discoveryInterval int
	routeCost         int
	localhost         core.IP4

	host core.Host

	stunMu      sync.Mutex
	stunURI     string
	stunAddr    *net.UDPAddr
	stunNeeded  bool
	stunIP      core.IP4
	stunPort    uint16
	stunTID     [12]byte
	stunTIDSeen bool

	peerMu sync.RWMutex
	peers  map[core.IP4]*Peer

	rtMu    sync.RWMutex
	rtTable map[core.IP4]PeerRouteEntry

	tunAddr core.Address
	aead    cipher.AEAD
	stateMu sync.RWMutex

	localP2PDisabled atomic.Bool
	startOnce        sync.Once
	closeOnce        sync.Once

	socketMu sync.Mutex
	socket   *net.UDPConn
	closed   bool
	tickTick uint64

	wg sync.WaitGroup
}

// NewManager creates a peer manager from client configuration.
func NewManager(password, stunURI string, discoveryInterval, routeCost, listenPort int, localhost string) *Manager {
	m := &Manager{
		password:          password,
		discoveryInterval: discoveryInterval,
		routeCost:         clampRouteCost(routeCost),
		listenPort:        listenPort,
		stunURI:           stunURI,
		peers:             make(map[core.IP4]*Peer),
		rtTable:           make(map[core.IP4]PeerRouteEntry),
		tickTick:          uint64(utils.RandomUint32()),
	}
	if localhost != "" {
		if ip, err := core.ParseIP4(localhost); err == nil {
			m.localhost = ip
		} else {
			utils.Warnf("invalid localhost address: %s", localhost)
		}
	}
	if listenPort < 0 || listenPort > 65535 {
		m.listenPort = 0
	}
	return m
}

func clampRouteCost(cost int) int {
	if cost < 0 {
		return 0
	}
	if cost > 1000 {
		return 1000
	}
	return cost
}

// Password returns the shared password used for key derivation.
func (m *Manager) Password() string { return m.password }

func (m *Manager) getTunIP() core.IP4 {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.tunAddr.Host
}

// Run resolves the STUN server and starts the peer message loop.
func (m *Manager) Run(host core.Host) error {
	m.host = host
	if err := m.updateStun(); err != nil {
		// A broken or unreachable STUN server only disables P2P; the client can
		// still use the cacao relay, so keep the tunnel alive.
		utils.Warnf("stun disabled, falling back to relay: %v", err)
	}
	if m.localhost.IsEmpty() {
		m.detectLocalhost()
	}
	m.wg.Add(1)
	go m.msgLoop()
	return nil
}

// Wait blocks until all peer goroutines have exited.
func (m *Manager) Wait() {
	m.wg.Wait()
}

// Close closes the UDP socket and stops all loops.
func (m *Manager) Close() {
	m.closeOnce.Do(func() {
		m.socketMu.Lock()
		conn := m.socket
		m.socket = nil
		m.closed = true
		m.socketMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
	})
}

func (m *Manager) updateStun() error {
	if m.stunURI == "" {
		return nil
	}
	parsed, err := url.Parse(m.stunURI)
	if err != nil {
		return fmt.Errorf("invalid stun uri %q: %w", m.stunURI, err)
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "3478"
	}
	address, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, port))
	if err != nil {
		return fmt.Errorf("resolve stun server %q: %w", m.stunURI, err)
	}
	m.stunMu.Lock()
	m.stunAddr = address
	m.stunMu.Unlock()
	return nil
}

func (m *Manager) stunEnabled() bool {
	m.stunMu.Lock()
	defer m.stunMu.Unlock()
	return m.stunAddr != nil
}

func (m *Manager) stunEndpoint() *net.UDPAddr {
	m.stunMu.Lock()
	defer m.stunMu.Unlock()
	return m.stunAddr
}

func (m *Manager) requestStun() {
	m.stunMu.Lock()
	m.stunNeeded = true
	m.stunMu.Unlock()
}

func (m *Manager) takeStunNeeded() bool {
	m.stunMu.Lock()
	defer m.stunMu.Unlock()
	needed := m.stunNeeded
	m.stunNeeded = false
	return needed
}

// LocalP2PDisabled reports whether client relay disabled local P2P.
func (m *Manager) LocalP2PDisabled() bool { return m.localP2PDisabled.Load() }

func (m *Manager) clientRelayEnabled() bool { return m.routeCost > 0 }

func (m *Manager) msgLoop() {
	defer m.wg.Done()
	for m.host.Running() {
		msg := m.host.PeerMsgQueue().Read()
		switch msg.Kind {
		case core.MsgTimeout:
		case core.MsgPacket:
			m.handlePacket(msg.Data)
		case core.MsgTunAddr:
			if err := m.handleTunAddr(msg.Data); err != nil {
				utils.Errorf("set tun addr failed: %v", err)
				m.host.Shutdown()
				return
			}
			m.startOnce.Do(func() {
				if err := m.startBackground(); err != nil {
					// Keep the WebSocket and TUN running; without the UDP
					// socket only P2P is unavailable and packets use the relay.
					utils.Errorf("peer socket init failed, falling back to relay: %v", err)
				}
			})
		case core.MsgSysRt:
			m.localP2PDisabled.Store(true)
		case core.MsgTryP2P:
			m.handleTryP2P(msg.Data)
		case core.MsgPubInfo:
			m.handlePubInfo(msg.Info)
		default:
			utils.Warnf("unexpected peer message type: %d", int(msg.Kind))
		}
	}
}

func (m *Manager) handleTunAddr(data []byte) error {
	addr, err := core.ParseAddress(string(data))
	if err != nil {
		return err
	}
	key := deriveKey(m.password, addr.Host)
	aead, err := newGCM(key)
	if err != nil {
		return err
	}
	m.stateMu.Lock()
	m.tunAddr = addr
	m.aead = aead
	m.stateMu.Unlock()
	return nil
}

func (m *Manager) startBackground() error {
	if !m.host.Running() {
		return nil
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: m.listenPort})
	if err != nil {
		return err
	}
	_ = conn.SetReadBuffer(16 * 1024 * 1024)
	_ = conn.SetWriteBuffer(16 * 1024 * 1024)
	// Re-check the closed flag under socketMu so a Close that races with this
	// startup cannot leave an unreferenced socket behind (closeOnce would not
	// run again).
	m.socketMu.Lock()
	if m.closed || !m.host.Running() {
		m.socketMu.Unlock()
		_ = conn.Close()
		return nil
	}
	m.socket = conn
	m.socketMu.Unlock()

	if local, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		utils.Debugf("listen port: %d", local.Port)
	}

	m.wg.Add(2)
	go m.tickLoop()
	go m.pollLoop(conn)
	return nil
}

func (m *Manager) detectLocalhost() {
	interfaces, err := net.Interfaces()
	if err != nil {
		utils.Warnf("local ip failed: %v", err)
		return
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if ip := ipNet.IP.To4(); ip != nil {
				copy(m.localhost[:], ip)
				utils.Debugf("localhost: %s", m.localhost.String())
				return
			}
		}
	}
}

func (m *Manager) tickLoop() {
	defer m.wg.Done()
	for m.host.Running() {
		wake := time.Now().Add(time.Second)

		if m.discoveryInterval > 0 && m.stunEnabled() {
			m.tickTick++
			if m.tickTick%uint64(m.discoveryInterval) == 0 {
				m.host.WsMsgQueue().Write(core.Msg{Kind: core.MsgDiscovery}, 0)
			}
		}

		for _, p := range m.snapshotPeers() {
			p.Tick()
		}

		if m.takeStunNeeded() {
			m.sendStunRequest()
		}

		if remaining := time.Until(wake); remaining > 0 {
			time.Sleep(remaining)
		}
	}
}

func (m *Manager) currentAEAD() cipher.AEAD {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return m.aead
}

// maxP2PDatagramSize is the receive buffer size for P2P UDP packets. A packet
// on the wire is at most MTU+49 bytes (20-byte IPIP header, 1-byte message
// kind, 12-byte IV and 16-byte GCM tag). The MTU may be configured up to 9000,
// so a single Ethernet frame is too small: a truncated datagram would fail
// authentication and be dropped silently. Size the buffer for the largest UDP
// payload instead.
const maxP2PDatagramSize = 64 * 1024

func (m *Manager) pollLoop(conn *net.UDPConn) {
	defer m.wg.Done()

	buffer := make([]byte, maxP2PDatagramSize)
	for m.host.Running() {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, address, err := conn.ReadFromUDP(buffer)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if m.host.Running() {
				utils.Warnf("peer poll failed: %v", err)
				m.host.Shutdown()
			}
			return
		}
		if n <= 0 {
			continue
		}
		data := buffer[:n]
		if m.isStunResponse(address, data) {
			m.handleStunResponse(data)
			continue
		}
		// Read the key per packet: a later MsgTunAddr must take effect.
		if plaintext, err := decryptGCM(m.currentAEAD(), data); err == nil {
			m.handleMessage(plaintext, address)
		}
	}
}

func (m *Manager) isStunResponse(address *net.UDPAddr, data []byte) bool {
	endpoint := m.stunEndpoint()
	if endpoint == nil || endpoint.Port != address.Port || !address.IP.Equal(endpoint.IP) {
		return false
	}
	if len(data) < 20 || data[0] != 0x01 || data[1] != 0x01 {
		return false
	}
	m.stunMu.Lock()
	seen := m.stunTIDSeen
	tid := m.stunTID
	m.stunMu.Unlock()
	return seen && bytes.Equal(data[8:20], tid[:])
}

func (m *Manager) sendStunRequest() {
	endpoint := m.stunEndpoint()
	if endpoint == nil {
		return
	}
	request := newStunRequest()
	m.stunMu.Lock()
	copy(m.stunTID[:], request[8:20])
	m.stunTIDSeen = true
	m.stunMu.Unlock()
	if m.sendTo(request, endpoint) != len(request) {
		utils.Warnf("the stun request was not completely sent")
	}
}

func (m *Manager) handleStunResponse(data []byte) {
	ip, port, ok := parseStunResponse(data)
	if !ok {
		utils.Warnf("stun response parse failed: %s", utils.ToHex(data))
		return
	}
	m.stunMu.Lock()
	m.stunIP = ip
	m.stunPort = port
	m.stunMu.Unlock()

	for _, p := range m.snapshotPeers() {
		p.HandleStunResponse()
	}
}

func (m *Manager) sendTo(data []byte, address *net.UDPAddr) int {
	m.socketMu.Lock()
	defer m.socketMu.Unlock()
	if m.socket == nil {
		return -1
	}
	n, err := m.socket.WriteToUDP(data, address)
	if err != nil {
		utils.Debugf("socket sendTo failed: %v", err)
		return -1
	}
	return n
}

func (m *Manager) sendPubInfo(info core.PubInfo) {
	info.Src = m.host.Address()
	if info.Local {
		info.IP = m.localhost
		m.socketMu.Lock()
		if m.socket != nil {
			if local, ok := m.socket.LocalAddr().(*net.UDPAddr); ok {
				info.Port = uint16(local.Port)
			}
		}
		m.socketMu.Unlock()
	} else {
		m.stunMu.Lock()
		info.IP = m.stunIP
		info.Port = m.stunPort
		m.stunMu.Unlock()
	}
	m.host.WsMsgQueue().Write(core.Msg{Kind: core.MsgPubInfo, Info: info}, 0)
}

func (m *Manager) handleMessage(data []byte, address *net.UDPAddr) {
	if len(data) == 0 {
		return
	}
	switch data[0] {
	case kindHeartbeat:
		m.handleHeartbeat(data, address)
	case kindForward:
		m.handleForward(data)
	case kindDelay:
		if m.clientRelayEnabled() {
			m.handleDelay(data)
		}
	case kindRoute:
		if m.clientRelayEnabled() {
			m.handleRoute(data)
		}
	default:
		utils.Infof("udp4 unknown message: %s", address.String())
	}
}

func (m *Manager) handleHeartbeat(data []byte, address *net.UDPAddr) {
	if len(data) < heartbeatLen {
		utils.Debugf("udp4 heartbeat failed: len %d address %s", len(data), address.String())
		return
	}
	tunIP := core.IP4{}
	copy(tunIP[:], data[1:5])
	ack := data[11]
	p := m.getPeer(tunIP)
	if p == nil {
		utils.Debugf("udp4 heartbeat find peer failed: tun ip %s", tunIP.String())
		return
	}
	p.HandleHeartbeat(address, ack)
}

func (m *Manager) handleForward(data []byte) {
	if len(data) < 1+core.IPv4HeaderLen {
		utils.Warnf("invalid forward message: %s", utils.ToHex(data))
		return
	}
	packet := data[1:]
	dst, ok := core.PacketDst(packet)
	if !ok {
		return
	}
	if dst == m.getTunIP() {
		m.host.TunMsgQueue().Write(core.Msg{Kind: core.MsgPacket, Data: packet}, 0)
		return
	}
	m.host.PeerMsgQueue().Write(core.Msg{Kind: core.MsgPacket, Data: packet}, 0)
}

func (m *Manager) handleDelay(data []byte) {
	msg, ok := parseDelay(data)
	if !ok {
		utils.Warnf("invalid delay message: %s", utils.ToHex(data))
		return
	}
	tunIP := m.getTunIP()
	if msg.dst == tunIP {
		if p := m.getPeer(msg.src); p != nil {
			if _, connected := p.IsConnected(); connected {
				_ = p.SendEncrypted(data)
			}
		}
		return
	}
	if msg.src == tunIP {
		p := m.getPeer(msg.dst)
		if p == nil {
			return
		}
		rtt := int32(utils.BootTime() - msg.timestamp)
		p.SetRTT(rtt)
		m.updateRtTable(PeerRouteEntry{Dst: msg.dst, Next: msg.dst, Rtt: rtt})
	}
}

func (m *Manager) handleRoute(data []byte) {
	if m.routeCost == 0 {
		return
	}
	msg, ok := parseRoute(data)
	if !ok {
		utils.Warnf("invalid route message: %s", utils.ToHex(data))
		return
	}
	if msg.dst != m.getTunIP() {
		m.updateRtTable(PeerRouteEntry{Dst: msg.dst, Next: msg.next, Rtt: msg.rtt})
	}
}

func (m *Manager) handlePacket(packet []byte) {
	dst, ok := core.PacketDst(packet)
	if !ok {
		return
	}
	if err := m.sendPacket(dst, packet); err == nil {
		return
	}
	m.host.WsMsgQueue().Write(core.Msg{Kind: core.MsgPacket, Data: packet}, 0)
}

func (m *Manager) sendPacket(dst core.IP4, packet []byte) error {
	if err := m.sendPacketRelay(dst, packet); err == nil {
		return nil
	}
	return m.sendPacketDirect(dst, packet)
}

func (m *Manager) sendPacketRelay(dst core.IP4, packet []byte) error {
	m.rtMu.RLock()
	entry, ok := m.rtTable[dst]
	m.rtMu.RUnlock()
	if !ok {
		return errNoRoute
	}
	return m.sendPacketDirect(entry.Next, packet)
}

func (m *Manager) sendPacketDirect(dst core.IP4, packet []byte) error {
	p := m.getPeer(dst)
	if p == nil {
		return errPeerNotFound
	}
	if _, connected := p.IsConnected(); !connected {
		return errPeerNotFound
	}
	return p.SendEncrypted(newForward(packet))
}

func (m *Manager) handleTryP2P(data []byte) {
	src, err := core.ParseIP4(string(data))
	if err != nil {
		return
	}
	m.getOrCreatePeer(src).TryConnect()
}

func (m *Manager) handlePubInfo(info core.PubInfo) {
	local := m.host.Address()
	if info.Src == local || info.Dst != local {
		utils.Warnf("invalid public info: src=[%s] dst=[%s]", info.Src.String(), info.Dst.String())
		return
	}
	m.getOrCreatePeer(info.Src).HandlePubInfo(info.IP, info.Port, info.Local)
}

func (m *Manager) getPeer(ip core.IP4) *Peer {
	m.peerMu.RLock()
	defer m.peerMu.RUnlock()
	return m.peers[ip]
}

func (m *Manager) getOrCreatePeer(ip core.IP4) *Peer {
	m.peerMu.RLock()
	peer := m.peers[ip]
	m.peerMu.RUnlock()
	if peer != nil {
		return peer
	}
	m.peerMu.Lock()
	defer m.peerMu.Unlock()
	if peer = m.peers[ip]; peer != nil {
		return peer
	}
	peer = NewPeer(ip, m)
	m.peers[ip] = peer
	return peer
}

func (m *Manager) snapshotPeers() []*Peer {
	m.peerMu.RLock()
	defer m.peerMu.RUnlock()
	peers := make([]*Peer, 0, len(m.peers))
	for _, p := range m.peers {
		peers = append(peers, p)
	}
	return peers
}

func (m *Manager) sendRtMessage(dst core.IP4, rtt int32) {
	message := newRoute(dst, m.getTunIP(), rtt, m.routeCost)
	for _, p := range m.snapshotPeers() {
		if _, connected := p.IsConnected(); connected {
			_ = p.SendEncrypted(message)
		}
	}
}

func (m *Manager) showRtChange(entry PeerRouteEntry) {
	rtt := "[deleted]"
	if entry.Rtt != RTTLimit {
		rtt = fmt.Sprintf("%d", entry.Rtt)
	}
	utils.Debugf("route: dst=%s next=%s delay=%s", entry.Dst.String(), entry.Next.String(), rtt)
}

func (m *Manager) updateRtTable(entry PeerRouteEntry) {
	isDirect := entry.Dst == entry.Next
	isDelete := entry.Rtt < 0 || entry.Rtt > 1000

	m.rtMu.Lock()
	old, hasOld := m.rtTable[entry.Dst]

	if isDirect && isDelete {
		for dst, e := range m.rtTable {
			if e.Next == entry.Next {
				e.Rtt = RTTLimit
				m.sendRtMessage(e.Dst, e.Rtt)
				m.showRtChange(e)
				delete(m.rtTable, dst)
			}
		}
		m.rtMu.Unlock()
		return
	}

	if isDirect && !isDelete {
		if !hasOld || old.Next == entry.Next || old.Rtt > entry.Rtt {
			m.rtTable[entry.Dst] = entry
			m.sendRtMessage(entry.Dst, entry.Rtt)
			m.showRtChange(entry)
		}
		m.rtMu.Unlock()
		return
	}

	if !isDirect && isDelete {
		if hasOld && old.Next == entry.Next {
			old.Rtt = RTTLimit
			m.rtTable[entry.Dst] = old
			m.sendRtMessage(old.Dst, old.Rtt)
			m.showRtChange(old)
			delete(m.rtTable, entry.Dst)
		}
		m.rtMu.Unlock()
		return
	}

	// !isDirect && !isDelete
	direct, ok := m.rtTable[entry.Next]
	if !ok {
		m.rtMu.Unlock()
		return
	}
	rttNow := direct.Rtt + entry.Rtt
	if !hasOld || old.Next == entry.Next || old.Rtt > rttNow {
		entry.Rtt = rttNow
		m.rtTable[entry.Dst] = entry
		m.sendRtMessage(entry.Dst, entry.Rtt)
		m.showRtChange(entry)
	}
	m.rtMu.Unlock()
}
