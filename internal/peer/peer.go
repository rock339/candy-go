// SPDX-License-Identifier: GPL-3.0-or-later

package peer

import (
	"crypto/cipher"
	crand "crypto/rand"
	"net"
	"sync"
	"time"

	"github.com/rock339/candy-go/internal/core"
	"github.com/rock339/candy-go/internal/utils"
)

type peerState int

const (
	stateInit peerState = iota
	statePreparing
	stateSynchronizing
	stateConnecting
	stateConnected
	stateWaiting
	stateFailed
)

func (s peerState) String() string {
	switch s {
	case stateInit:
		return "INIT"
	case statePreparing:
		return "PREPARING"
	case stateSynchronizing:
		return "SYNCHRONIZING"
	case stateConnecting:
		return "CONNECTING"
	case stateConnected:
		return "CONNECTED"
	case stateWaiting:
		return "WAITING"
	case stateFailed:
		return "FAILED"
	default:
		return "UNKNOWN"
	}
}

// Peer tracks the connection state towards one remote candy client.
type Peer struct {
	mgr  *Manager
	addr core.IP4
	aead cipher.AEAD

	mu         sync.Mutex
	state      peerState
	ack        uint8
	retry      int32
	rtt        int32
	tickCount  uint32
	lastActive time.Time
	wide       *net.UDPAddr
	local      *net.UDPAddr
	real       *net.UDPAddr
}

// NewPeer creates a peer for the given tunnel address.
func NewPeer(addr core.IP4, mgr *Manager) *Peer {
	key := deriveKey(mgr.Password(), addr)
	block, err := newGCM(key)
	if err != nil {
		utils.Errorf("peer cipher init failed: %v", err)
	}
	return &Peer{
		mgr:       mgr,
		addr:      addr,
		aead:      block,
		retry:     retryMin,
		rtt:       RTTLimit,
		tickCount: utils.RandomUint32(),
	}
}

func isLocalNetwork(addr *net.UDPAddr) bool {
	ip := addr.IP.To4()
	if ip == nil {
		utils.Errorf("unexpected ipv6 local address")
		return false
	}
	ip4 := net.IP(ip)
	return ip4.IsPrivate() || ip4.IsLinkLocalUnicast()
}

func (p *Peer) checkLocked(duration time.Duration) bool {
	return time.Since(p.lastActive) < duration
}

// updateStateLocked must be called with p.mu held.
func (p *Peer) updateStateLocked(state peerState) bool {
	p.lastActive = time.Now()
	if p.state == state {
		return false
	}
	utils.Debugf("state: %s %s => %s", p.addr.String(), p.state.String(), state.String())

	previous := p.state
	if state == stateInit || state == stateWaiting || state == stateFailed {
		p.resetStateLocked()
	}
	if previous == stateWaiting && state == stateInit {
		p.retry *= 2
		if p.retry > retryMax {
			p.retry = retryMax
		}
	} else if state == stateInit || state == stateFailed {
		p.retry = retryMin
	}
	p.state = state
	return true
}

func (p *Peer) resetStateLocked() {
	p.wide = nil
	p.local = nil
	p.real = nil
	p.ack = 0
	p.rtt = RTTLimit
}

// TryConnect moves a fresh peer into the preparing state.
func (p *Peer) TryConnect() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state == stateInit {
		p.updateStateLocked(statePreparing)
	}
}

// IsConnected returns the measured RTT when the peer is connected.
func (p *Peer) IsConnected() (int32, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state == stateConnected {
		return p.rtt, true
	}
	return RTTLimit, false
}

// SetRTT updates the last measured round trip time.
func (p *Peer) SetRTT(rtt int32) {
	p.mu.Lock()
	p.rtt = rtt
	p.mu.Unlock()
}

// SendEncrypted encrypts and sends data over the current real endpoint.
func (p *Peer) SendEncrypted(data []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sendEncryptedLocked(data)
}

func (p *Peer) sendEncryptedLocked(data []byte) error {
	encrypted, err := p.encryptLocked(data)
	if err != nil {
		return err
	}
	return p.sendLocked(encrypted)
}

func (p *Peer) sendLocked(data []byte) error {
	if p.real == nil {
		return errNoEndpoint
	}
	if p.mgr.sendTo(data, p.real) != len(data) {
		return errShortWrite
	}
	return nil
}

func (p *Peer) encryptLocked(plaintext []byte) ([]byte, error) {
	return encryptGCM(p.aead, plaintext)
}

// HandleStunResponse advances the state after a STUN binding response.
func (p *Peer) HandleStunResponse() {
	p.mu.Lock()
	if p.state != statePreparing {
		p.mu.Unlock()
		return
	}
	if p.wide == nil {
		p.updateStateLocked(stateSynchronizing)
	} else {
		p.updateStateLocked(stateConnecting)
	}
	p.mu.Unlock()

	p.mgr.sendPubInfo(core.PubInfo{Dst: p.addr})
}

// HandlePubInfo records a NAT endpoint learned through the server.
func (p *Peer) HandlePubInfo(ip core.IP4, port uint16, local bool) {
	address := &net.UDPAddr{IP: net.IP(ip[:]), Port: int(port)}

	p.mu.Lock()
	if local {
		p.local = address
		p.mu.Unlock()
		return
	}
	p.wide = address

	if p.state == stateConnected {
		p.mu.Unlock()
		return
	}
	if p.state == stateSynchronizing {
		p.updateStateLocked(stateConnecting)
		p.mu.Unlock()
		return
	}
	if p.state != stateConnecting {
		p.updateStateLocked(statePreparing)
		p.mu.Unlock()
		p.mgr.sendPubInfo(core.PubInfo{Dst: p.addr, Local: true})
		return
	}
	p.mu.Unlock()
}

// HandleHeartbeat processes an authenticated heartbeat from address.
func (p *Peer) HandleHeartbeat(address *net.UDPAddr, ack uint8) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.state == stateInit || p.state == stateWaiting || p.state == stateFailed {
		utils.Debugf("heartbeat peer state invalid: %s %s", p.addr.String(), p.state.String())
		return
	}

	if !isLocalNetwork(address) {
		p.wide = address
	} else if !p.mgr.LocalP2PDisabled() {
		p.local = address
	} else {
		return
	}

	if p.real == nil || isLocalNetwork(address) || !isLocalNetwork(p.real) {
		p.real = address
	}

	if p.ack == 0 {
		p.ack = 1
	}

	if ack != 0 && p.updateStateLocked(stateConnected) {
		p.sendDelayLocked()
	}
}

// Tick advances the peer state machine once.
func (p *Peer) Tick() {
	p.mu.Lock()

	var post func()
	switch p.state {
	case stateInit:
	case statePreparing:
		if p.mgr.stunEnabled() && p.checkLocked(10*time.Second) {
			post = p.mgr.requestStun
		} else {
			p.updateStateLocked(stateFailed)
		}
	case stateSynchronizing:
		if p.checkLocked(10 * time.Second) {
			p.sendHeartbeatLocked()
		} else {
			p.updateStateLocked(stateFailed)
		}
	case stateConnecting:
		if p.checkLocked(10 * time.Second) {
			p.sendHeartbeatLocked()
		} else {
			p.updateStateLocked(stateWaiting)
		}
	case stateConnected:
		if p.checkLocked(3 * time.Second) {
			p.sendHeartbeatLocked()
			if p.mgr.clientRelayEnabled() && p.tickCount%relayRefreshTicks == 0 {
				p.sendDelayLocked()
			}
		} else {
			p.updateStateLocked(stateInit)
			if p.mgr.clientRelayEnabled() {
				addr := p.addr
				post = func() { p.mgr.updateRtTable(PeerRouteEntry{Dst: addr, Next: addr, Rtt: RTTLimit}) }
			}
		}
	case stateWaiting:
		if !p.checkLocked(time.Duration(p.retry) * time.Second) {
			p.updateStateLocked(stateInit)
		}
	case stateFailed:
	}
	p.tickCount++
	p.mu.Unlock()

	if post != nil {
		post()
	}
}

func (p *Peer) sendHeartbeatLocked() {
	heartbeat := newHeartbeat(p.mgr.getTunIP(), p.ack)
	encrypted, err := p.encryptLocked(heartbeat)
	if err != nil {
		return
	}
	if p.real != nil && p.state == stateConnected {
		p.mgr.sendTo(encrypted, p.real)
	}
	if p.wide != nil && p.state == stateConnecting {
		p.mgr.sendTo(encrypted, p.wide)
	}
	if p.local != nil && (p.state == statePreparing || p.state == stateSynchronizing || p.state == stateConnecting) {
		p.mgr.sendTo(encrypted, p.local)
	}
}

func (p *Peer) sendDelayLocked() {
	delay := newDelay(p.mgr.getTunIP(), p.addr, utils.BootTime())
	_ = p.sendEncryptedLocked(delay)
}

func encryptGCM(aead cipher.AEAD, plaintext []byte) ([]byte, error) {
	iv := make([]byte, 12)
	if _, err := crand.Read(iv); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, iv, plaintext, nil)
	tag := sealed[len(sealed)-16:]
	ciphertext := sealed[:len(sealed)-16]

	out := make([]byte, 0, 12+16+len(ciphertext))
	out = append(out, iv...)
	out = append(out, tag...)
	out = append(out, ciphertext...)
	return out, nil
}

func decryptGCM(aead cipher.AEAD, ciphertext []byte) ([]byte, error) {
	if aead == nil || len(ciphertext) < 28 {
		return nil, errInvalidCiphertext
	}
	iv := ciphertext[:12]
	tag := ciphertext[12:28]
	data := ciphertext[28:]

	sealed := make([]byte, 0, len(data)+len(tag))
	sealed = append(sealed, data...)
	sealed = append(sealed, tag...)
	return aead.Open(nil, iv, sealed, nil)
}
