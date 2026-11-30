// SPDX-License-Identifier: GPL-3.0-or-later

// Package tun owns the virtual network interface and the system route table
// updates pushed by the server.
package tun

import (
	"errors"
	"sync"

	"github.com/rock339/candy-go/internal/core"
	"github.com/rock339/candy-go/internal/utils"
)

var errInvalidDeviceName = errors.New("tun device returned an empty name")

// device is the platform specific packet interface.
type device interface {
	// ReadPacket reads one IPv4 packet into buf and returns its length. A
	// return value of zero without an error means a read timeout.
	ReadPacket(buf []byte) (int, error)
	WritePacket(packet []byte) error
	Name() string
	Close() error
}

// maxRoutes bounds the number of system routes accepted from the server.
const maxRoutes = 4096

// Tun reads packets from the virtual interface, applies system routes and
// forwards packets to the peer module. It mirrors the original TUN module.
type Tun struct {
	name   string
	mtu    int
	strict bool

	mu      sync.RWMutex
	ip      core.IP4
	mask    core.IP4
	dev     device
	devName string
	routes  []core.SysRouteEntry

	host      core.Host
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// New creates a TUN module for the given interface name suffix, MTU and strict
// packet validation mode.
func New(name string, mtu int, strict bool) *Tun {
	if mtu <= 0 {
		mtu = 1400
	}
	return &Tun{name: name, mtu: mtu, strict: strict}
}

// Run starts the TUN message loop. The device itself is created once the
// server assigns an address.
func (t *Tun) Run(host core.Host) error {
	t.host = host
	t.wg.Add(1)
	go t.msgLoop()
	return nil
}

// Wait blocks until all TUN goroutines have exited.
func (t *Tun) Wait() {
	t.wg.Wait()
}

// CloseDevice closes the virtual interface if it is open.
func (t *Tun) CloseDevice() {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		dev := t.dev
		t.dev = nil
		t.mu.Unlock()
		if dev != nil {
			_ = dev.Close()
		}
	})
}

// GetIP returns the current tunnel address.
func (t *Tun) GetIP() core.IP4 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.ip
}

// GetMask returns the current tunnel netmask.
func (t *Tun) GetMask() core.IP4 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.mask
}

func (t *Tun) msgLoop() {
	defer t.wg.Done()
	for t.host.Running() {
		msg := t.host.TunMsgQueue().Read()
		switch msg.Kind {
		case core.MsgTimeout:
		case core.MsgPacket:
			t.handlePacket(msg.Data)
		case core.MsgTunAddr:
			if err := t.handleTunAddr(msg.Data); err != nil {
				utils.Errorf("tun up failed: %v", err)
				t.host.Shutdown()
				return
			}
		case core.MsgSysRt:
			if err := t.handleSysRt(msg.Data); err != nil {
				utils.Errorf("tun route failed: %v", err)
				t.host.Shutdown()
				return
			}
		default:
			utils.Warnf("unexpected tun message type: %d", int(msg.Kind))
		}
	}
}

func (t *Tun) handleTunAddr(data []byte) error {
	if err := t.setAddress(string(data)); err != nil {
		return err
	}
	return t.up()
}

func (t *Tun) setAddress(cidr string) error {
	address, err := core.ParseAddress(cidr)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.ip = address.Host
	t.mask = address.Mask
	t.mu.Unlock()
	utils.Infof("client address: %s", address.ToCIDR())
	return nil
}

func (t *Tun) up() error {
	t.mu.RLock()
	dev := t.dev
	devName := t.devName
	ip, mask := t.ip, t.mask
	t.mu.RUnlock()
	if dev != nil {
		// Reconfigure an existing device instead of creating a second one.
		// This keeps the interface address in sync when the server assigns a
		// new address without restarting the client.
		if devName == "" {
			return nil
		}
		return configureDevice(devName, ip, mask, t.mtu)
	}

	name := "candy"
	if t.name != "" {
		name = "candy-" + t.name
	}
	dev, err := createDevice(name, t.mtu)
	if err != nil {
		return err
	}
	actual := dev.Name()
	if actual == "" {
		_ = dev.Close()
		return errInvalidDeviceName
	}

	if err := configureDevice(actual, ip, mask, t.mtu); err != nil {
		_ = dev.Close()
		return err
	}

	t.mu.Lock()
	t.dev = dev
	t.devName = actual
	t.mu.Unlock()

	t.wg.Add(1)
	go t.readLoop(dev)
	return nil
}

func (t *Tun) readLoop(dev device) {
	defer t.wg.Done()
	buffer := make([]byte, t.mtu+64)
	for t.host.Running() {
		n, err := dev.ReadPacket(buffer)
		if err != nil {
			if t.host.Running() {
				utils.Warnf("tun read failed: %v", err)
				t.host.Shutdown()
			}
			break
		}
		if n <= 0 {
			continue
		}
		t.handleTunDevice(buffer[:n])
	}
	t.down()
}

func (t *Tun) down() {
	t.mu.Lock()
	dev := t.dev
	t.dev = nil
	t.mu.Unlock()
	if dev != nil {
		_ = dev.Close()
	}
}

func (t *Tun) handleTunDevice(packet []byte) {
	if len(packet) < core.IPv4HeaderLen || !core.IsIPv4(packet) {
		return
	}
	ip := t.GetIP()
	dst, _ := core.PacketDst(packet)

	// Strict mode checks local delivery before the route lookup, matching the
	// ordering of the original implementation.
	if t.strict && dst == ip {
		t.writePacket(packet)
		return
	}

	nextHop := t.lookupRoute(dst)
	if !nextHop.IsEmpty() {
		packet = core.Encapsulate(packet, ip, nextHop)
		dst, _ = core.PacketDst(packet)
	}

	if !t.strict && dst == ip {
		t.writePacket(packet)
		return
	}

	if t.invalidSrcDst(packet) {
		src, _ := core.PacketSrc(packet)
		utils.Debugf("packet src=%s or dst=%s not in tun network, dropping", src.String(), dst.String())
		return
	}

	// The read buffer is reused for the next packet, so hand a private copy to
	// the queue instead of aliasing it.
	data := make([]byte, len(packet))
	copy(data, packet)
	t.host.PeerMsgQueue().Write(core.Msg{Kind: core.MsgPacket, Data: data}, 0)
}

func (t *Tun) lookupRoute(dst core.IP4) core.IP4 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, route := range t.routes {
		if dst.And(route.Mask) == route.Dst {
			return route.Nexthop
		}
	}
	return core.IP4{}
}

func (t *Tun) handlePacket(packet []byte) {
	if len(packet) < core.IPv4HeaderLen {
		utils.Warnf("invalid IPv4 packet: %s", utils.ToHex(packet))
		return
	}
	if core.IsIPIP(packet) {
		packet = packet[core.IPv4HeaderLen:]
	}
	t.writePacket(packet)
}

func (t *Tun) writePacket(packet []byte) {
	t.mu.RLock()
	dev := t.dev
	t.mu.RUnlock()
	if dev == nil {
		return
	}
	if err := dev.WritePacket(packet); err != nil {
		utils.Debugf("tun write failed: %v", err)
	}
}

func (t *Tun) handleSysRt(data []byte) error {
	if len(data) < 12 {
		return nil
	}
	entry := core.DecodeSysRouteEntry(data[:12])
	if entry.Nexthop == t.GetIP() {
		return nil
	}
	utils.Infof("route: %s/%d via %s", entry.Dst.String(), entry.Mask.Prefix(), entry.Nexthop.String())

	t.mu.Lock()
	if len(t.routes) >= maxRoutes {
		t.mu.Unlock()
		utils.Warnf("too many system routes, dropping %s/%d", entry.Dst.String(), entry.Mask.Prefix())
		return nil
	}
	t.routes = append(t.routes, entry)
	name := t.devName
	t.mu.Unlock()

	return addSystemRoute(name, entry)
}

func (t *Tun) inTunNetwork(addr core.IP4) bool {
	ip := t.GetIP()
	mask := t.GetMask()
	return addr.And(mask) == ip.And(mask)
}

func (t *Tun) invalidSrcDst(packet []byte) bool {
	if !t.strict {
		return false
	}
	src, okSrc := core.PacketSrc(packet)
	dst, okDst := core.PacketDst(packet)
	if !okSrc || !okDst {
		return true
	}
	if t.inTunNetwork(src) && t.inTunNetwork(dst) {
		return false
	}
	if dst == core.MustIP4("255.255.255.255") {
		return false
	}
	if dst.And(core.MustIP4("240.0.0.0")) == core.MustIP4("224.0.0.0") {
		return false
	}
	return true
}
