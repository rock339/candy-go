// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package tun

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"unsafe"

	"github.com/rock339/candy-go/internal/core"
	"golang.org/x/sys/unix"
)

type linuxDevice struct {
	file *os.File
	fd   int
	name string
}

func createDevice(name string, mtu int) (device, error) {
	if len(name) >= unix.IFNAMSIZ {
		name = name[:unix.IFNAMSIZ-1]
	}
	file, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	ifreq, err := unix.NewIfreq(name)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	ifreq.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(int(file.Fd()), unix.TUNSETIFF, ifreq); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("TUNSETIFF: %w", err)
	}
	if err := unix.SetNonblock(int(file.Fd()), true); err != nil {
		_ = file.Close()
		return nil, err
	}
	return &linuxDevice{file: file, fd: int(file.Fd()), name: ifreq.Name()}, nil
}

func (d *linuxDevice) Name() string { return d.name }

func (d *linuxDevice) ReadPacket(buffer []byte) (int, error) {
	fds := []unix.PollFd{{Fd: int32(d.fd), Events: unix.POLLIN}}
	for {
		ready, err := unix.Poll(fds, 1000)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return 0, err
		}
		if ready == 0 {
			return 0, nil
		}
		if fds[0].Revents&unix.POLLNVAL != 0 {
			return 0, os.ErrClosed
		}
		if fds[0].Revents&(unix.POLLIN|unix.POLLERR|unix.POLLHUP) == 0 {
			continue
		}
		n, err := unix.Read(d.fd, buffer)
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		return n, nil
	}
}

func (d *linuxDevice) WritePacket(packet []byte) error {
	_, err := unix.Write(d.fd, packet)
	return err
}

func (d *linuxDevice) Close() error { return d.file.Close() }

func configureDevice(name string, ip, mask core.IP4, mtu int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	setAddress := func(value core.IP4, request uint) error {
		ifreq, err := unix.NewIfreq(name)
		if err != nil {
			return err
		}
		if err := ifreq.SetInet4Addr(value[:]); err != nil {
			return err
		}
		return unix.IoctlIfreq(fd, request, ifreq)
	}

	if err := setAddress(ip, unix.SIOCSIFADDR); err != nil {
		return fmt.Errorf("set ip address: %w", err)
	}
	if err := setAddress(mask, unix.SIOCSIFNETMASK); err != nil {
		return fmt.Errorf("set netmask: %w", err)
	}

	mtuReq, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	mtuReq.SetUint32(uint32(mtu))
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFMTU, mtuReq); err != nil {
		return fmt.Errorf("set mtu: %w", err)
	}

	flagsReq, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, flagsReq); err != nil {
		return fmt.Errorf("get interface flags: %w", err)
	}
	flagsReq.SetUint16(flagsReq.Uint16() | unix.IFF_UP | unix.IFF_RUNNING)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, flagsReq); err != nil {
		return fmt.Errorf("set interface flags: %w", err)
	}
	return nil
}

const (
	nlmsgNewRoute = 24
	nlmFRequest   = 0x1
	nlmFAck       = 0x4
	nlmFCreate    = 0x400
	nlmFExcl      = 0x200
	rtProtStatic  = 4
)

func appendRouteAttr(buffer []byte, attrType uint16, data []byte) []byte {
	length := 4 + len(data)
	var header [4]byte
	binary.NativeEndian.PutUint16(header[0:2], uint16(length))
	binary.NativeEndian.PutUint16(header[2:4], attrType)
	buffer = append(buffer, header[:]...)
	buffer = append(buffer, data...)
	for len(buffer)%4 != 0 {
		buffer = append(buffer, 0)
	}
	return buffer
}

func addSystemRoute(name string, entry core.SysRouteEntry) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}

	attrs := make([]byte, 0, 64)
	dst := entry.Dst.And(entry.Mask)
	attrs = appendRouteAttr(attrs, unix.RTA_DST, dst[:])
	attrs = appendRouteAttr(attrs, unix.RTA_GATEWAY, entry.Nexthop[:])
	var oif [4]byte
	binary.NativeEndian.PutUint32(oif[:], uint32(iface.Index))
	attrs = appendRouteAttr(attrs, unix.RTA_OIF, oif[:])

	total := unix.SizeofNlMsghdr + unix.SizeofRtMsg + len(attrs)
	message := make([]byte, total)
	header := (*unix.NlMsghdr)(unsafe.Pointer(&message[0]))
	header.Len = uint32(total)
	header.Type = nlmsgNewRoute
	header.Flags = nlmFRequest | nlmFAck | nlmFCreate | nlmFExcl
	header.Seq = 1

	rtmsg := (*unix.RtMsg)(unsafe.Pointer(&message[unix.SizeofNlMsghdr]))
	rtmsg.Family = unix.AF_INET
	rtmsg.Dst_len = uint8(entry.Mask.Prefix())
	rtmsg.Table = unix.RT_TABLE_MAIN
	rtmsg.Protocol = rtProtStatic
	rtmsg.Scope = unix.RT_SCOPE_UNIVERSE
	rtmsg.Type = unix.RTN_UNICAST

	copy(message[unix.SizeofNlMsghdr+unix.SizeofRtMsg:], attrs)

	if err := unix.Sendto(fd, message, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}

	response := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, response, 0)
	if err != nil {
		return err
	}
	for offset := 0; offset+unix.SizeofNlMsghdr <= n; {
		header := (*unix.NlMsghdr)(unsafe.Pointer(&response[offset]))
		if header.Len < unix.SizeofNlMsghdr || offset+int(header.Len) > n {
			break
		}
		if header.Type == unix.NLMSG_ERROR {
			data := response[offset+unix.SizeofNlMsghdr : offset+int(header.Len)]
			if len(data) >= 4 {
				code := int32(binary.NativeEndian.Uint32(data[:4]))
				if code != 0 {
					errno := unix.Errno(-code)
					if errno == unix.EEXIST {
						// The route already exists (for example the server
						// pushed the same entry twice); treat it as success
						// instead of tearing down the whole client.
						return nil
					}
					return fmt.Errorf("netlink route add failed: %v", errno)
				}
			}
		}
		offset += (int(header.Len) + 3) &^ 3
	}
	return nil
}
