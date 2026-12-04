// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	settings           = 1
	open               = 3
	openOK             = 4
	openErr            = 5
	pingFrame          = 0x10
	pongFrame          = 0x11
	goAway             = 0x12
	paddingFrame       = 0x14
	maxFlows              = 256
	openFlagPacketAddr    = 0x01
	openErrGeneric        = uint16(7)
	openErrUDPUnsupported = uint16(8)
)

// ErrDownstreamUDPUnsupported is returned when the OProto receiver's downstream
// exit deterministically rejects UDP (for example a TCP-only SOCKS5 proxy
// returning RFC 1928 code=7 or an HTTP CONNECT proxy).
var ErrDownstreamUDPUnsupported = errors.New("OProto downstream does not support UDP")

func isUDPUnsupportedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrDownstreamUDPUnsupported) || errors.Is(err, errors.ErrUnsupported) {
		return true
	}
	var unk net.UnknownNetworkError
	if errors.As(err, &unk) && strings.Contains(strings.ToLower(string(unk)), "udp") {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "code=7") ||
		strings.Contains(msg, "command not supported") ||
		strings.Contains(msg, "does not support udp") ||
		strings.Contains(msg, "udp not supported") ||
		strings.Contains(msg, "udp is not supported") ||
		strings.Contains(msg, "udp disabled") ||
		strings.Contains(msg, "unknown network udp")
}

func goAwayBody(code uint16, lastID uint32) []byte {
	var b [6]byte
	binary.BigEndian.PutUint16(b[:2], code)
	binary.BigEndian.PutUint32(b[2:6], lastID)
	return b[:]
}

var errProtocol = errors.New("invalid OProto control frame")

type frame struct {
	kind byte
	id   uint32
	body []byte
}

func readFrame(r io.Reader) (frame, error) {
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return frame{}, err
	}
	size := binary.BigEndian.Uint16(header[6:])
	if header[1] != 0 {
		return frame{}, errProtocol
	}
	f := frame{header[0], binary.BigEndian.Uint32(header[2:]), make([]byte, size)}
	_, err := io.ReadFull(r, f.body)
	return f, err
}

func appendFrame(dst []byte, f frame) []byte {
	dst = append(dst, f.kind, 0)
	dst = binary.BigEndian.AppendUint32(dst, f.id)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(f.body)))
	return append(dst, f.body...)
}

func writeFrame(w io.Writer, f frame) error {
	return writeAll(w, appendFrame(make([]byte, 0, 8+len(f.body)), f))
}

func settingsFrame(capacity uint64, datagrams bool) frame {
	var datagramCapacity, enabled uint64
	if datagrams {
		datagramCapacity, enabled = maxDatagramFlows, 1
	}
	b := binary.BigEndian.AppendUint16(nil, 9)
	for i, value := range []uint64{capacity, datagramCapacity, 262144, 8388608, 65507, 0, 0, enabled, enabled} {
		b = binary.BigEndian.AppendUint16(b, uint16(i+1))
		b = binary.BigEndian.AppendUint64(b, value)
	}
	return frame{kind: settings, body: b}
}

const streamActivationSetting = 0x8001
const streamActivationByte = 0

func quicSettings(capacity uint64, datagrams bool) frame {
	f := settingsFrame(capacity, datagrams)
	binary.BigEndian.PutUint16(f.body, 10)
	f.body = binary.BigEndian.AppendUint16(f.body, streamActivationSetting)
	f.body = binary.BigEndian.AppendUint64(f.body, 1)
	return f
}

func readSettings(r io.Reader) (uint64, int, bool, error) {
	f, err := readFrame(r)
	if err != nil {
		return 0, 0, false, err
	}
	if f.kind != settings || f.id != 0 || len(f.body) < 2 ||
		len(f.body) != 2+10*int(binary.BigEndian.Uint16(f.body)) {
		return 0, 0, false, errProtocol
	}
	seen := make(map[uint16]bool)
	capacity := uint64(maxFlows)
	datagrams := 0
	enabled := false
	activation := false
	for b := f.body[2:]; len(b) != 0; b = b[10:] {
		id := binary.BigEndian.Uint16(b)
		value := binary.BigEndian.Uint64(b[2:])
		if seen[id] || (id < 1 || id > 9) && id&0x8000 == 0 ||
			(id == 6 || id == 8 || id == 9) && value > 1 {
			return 0, 0, false, errProtocol
		}
		seen[id] = true
		if id == 1 {
			capacity = min(value, maxFlows)
		}
		if id == 2 {
			datagrams = int(min(value, maxDatagramFlows))
		}
		if id == streamActivationSetting {
			if value > 1 {
				return 0, 0, false, errProtocol
			}
			activation = value == 1
		}
		if id == 8 {
			enabled = value == 1
		}
	}
	if !enabled {
		datagrams = 0
	}
	return capacity, datagrams, activation, nil
}

type Request struct {
	Route, Grant uint64
	HopLimit     byte
	Target       string
	RouteTag     string
	PacketAddr   bool
}

func targetBytes(target string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, errors.New("invalid OProto destination")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("invalid OProto destination port")
	}
	var raw []byte
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		kind := byte(4)
		if ip.Is4() {
			kind = 1
		}
		raw = append([]byte{kind}, ip.AsSlice()...)
	} else {
		host = strings.ToLower(host)
		if len(host) == 0 || len(host) > 253 {
			return nil, errors.New("invalid OProto destination host")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, errors.New("invalid OProto destination label")
			}
			for _, c := range label {
				if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
					return nil, errors.New("OProto destination must be an IP or ASCII DNS name")
				}
			}
		}
		raw = append([]byte{3, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(raw, uint16(port)), nil
}

func CanonicalTarget(target string) (string, error) {
	raw, err := targetBytes(target)
	if err != nil {
		return "", err
	}
	host, _, err := parseTarget(raw)
	return host, err
}

func parseTarget(b []byte) (string, []byte, error) {
	if len(b) < 1 {
		return "", nil, errProtocol
	}
	var n, offset int
	switch b[0] {
	case 1:
		n, offset = 4, 1
	case 4:
		n, offset = 16, 1
	case 3:
		if len(b) < 2 {
			return "", nil, errProtocol
		}
		n, offset = int(b[1]), 2
	default:
		return "", nil, errProtocol
	}
	end := offset + n
	if len(b) < end+2 {
		return "", nil, errProtocol
	}
	host := string(b[offset:end])
	if b[0] != 3 {
		ip, _ := netip.AddrFromSlice(b[offset:end])
		host = ip.Unmap().String()
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(b[end:])))), b[end+2:], nil
}

func openBody(r Request, streamID uint64) ([]byte, error) {
	if r.Route == 0 || r.Grant == 0 || r.HopLimit == 0 {
		return nil, errors.New("OProto requires route, grant and nonzero hop limit")
	}
	if streamID != 0 && r.PacketAddr {
		return nil, errors.New("OProto packet address mode is only valid for datagram flows")
	}
	target, err := targetBytes(r.Target)
	if err != nil {
		return nil, err
	}
	b := binary.BigEndian.AppendUint64(nil, r.Route)
	b = binary.BigEndian.AppendUint64(b, r.Grant)
	b = append(b, 1, 0, r.HopLimit, 0)
	if streamID == 0 {
		b[16], b[17] = 2, 3
		if r.PacketAddr {
			b[19] = openFlagPacketAddr
		}
		return append(b, target...), nil
	}
	return append(binary.BigEndian.AppendUint64(b, streamID), target...), nil
}

func parseOpen(b []byte) (Request, uint64, []byte, error) {
	if len(b) < 20 || b[18] == 0 || binary.BigEndian.Uint64(b) == 0 || binary.BigEndian.Uint64(b[8:]) == 0 {
		return Request{}, 0, nil, errProtocol
	}
	var id uint64
	var packetAddr bool
	offset := 20
	switch {
	case b[16] == 1 && b[17] == 0 && b[19] == 0 && len(b) >= 28:
		id = binary.BigEndian.Uint64(b[20:])
		if id == 0 || id >= 1<<62 || id%4 != 0 {
			return Request{}, 0, nil, errProtocol
		}
		offset = 28
	case b[16] == 2 && b[17] == 3 && (b[19] == 0 || b[19] == openFlagPacketAddr):
		packetAddr = b[19] == openFlagPacketAddr
	default:
		return Request{}, 0, nil, errProtocol
	}
	target, initial, err := parseTarget(b[offset:])
	if err != nil || len(initial) > 4096 || id == 0 && len(initial) > 0 {
		return Request{}, 0, nil, errProtocol
	}
	target, err = CanonicalTarget(target)
	if err != nil {
		return Request{}, 0, nil, fmt.Errorf("%w: destination", errProtocol)
	}
	return Request{Route: binary.BigEndian.Uint64(b), Grant: binary.BigEndian.Uint64(b[8:]), HopLimit: b[18], Target: target, PacketAddr: packetAddr}, id, initial, nil
}

// encodePacketBody prefixes p with the canonical OProto wire address (ATYP+ADDR+PORT).
func encodePacketBody(addr net.Addr, fallback packetAddress, p []byte) ([]byte, error) {
	if addr == nil {
		if fallback == "" {
			return nil, errors.New("OProto packet session requires a destination address")
		}
		addr = fallback
	}
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil && len(udp.IP) > 0 && udp.Port > 0 && udp.Port <= 65535 {
		if ip, ok := netip.AddrFromSlice(udp.IP); ok && ip.Zone() == "" {
			ip = ip.Unmap()
			if ip.Is4() {
				a4 := ip.As4()
				out := make([]byte, 7+len(p))
				out[0] = 1
				copy(out[1:5], a4[:])
				binary.BigEndian.PutUint16(out[5:7], uint16(udp.Port))
				copy(out[7:], p)
				return out, nil
			}
			a16 := ip.As16()
			out := make([]byte, 19+len(p))
			out[0] = 4
			copy(out[1:17], a16[:])
			binary.BigEndian.PutUint16(out[17:19], uint16(udp.Port))
			copy(out[19:], p)
			return out, nil
		}
	}
	rawAddr, err := targetBytes(addr.String())
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(rawAddr)+len(p))
	copy(out, rawAddr)
	copy(out[len(rawAddr):], p)
	return out, nil
}

// decodePacketBody extracts the packet address, optional canonical target string, and payload
// from a PacketAddr datagram body.
func decodePacketBody(body []byte, needCanonical bool) (net.Addr, string, []byte, error) {
	if len(body) < 1 {
		return nil, "", nil, errProtocol
	}
	switch body[0] {
	case 1:
		if len(body) < 7 {
			return nil, "", nil, errProtocol
		}
		port := binary.BigEndian.Uint16(body[5:7])
		if port == 0 {
			return nil, "", nil, errProtocol
		}
		ipBytes := [4]byte{body[1], body[2], body[3], body[4]}
		addr := &net.UDPAddr{IP: net.IP(ipBytes[:]), Port: int(port)}
		var canonical string
		if needCanonical {
			canonical = netip.AddrPortFrom(netip.AddrFrom4(ipBytes), port).String()
		}
		return addr, canonical, body[7:], nil
	case 4:
		if len(body) < 19 {
			return nil, "", nil, errProtocol
		}
		port := binary.BigEndian.Uint16(body[17:19])
		if port == 0 {
			return nil, "", nil, errProtocol
		}
		var ipBytes [16]byte
		copy(ipBytes[:], body[1:17])
		ip := netip.AddrFrom16(ipBytes).Unmap()
		addr := &net.UDPAddr{IP: ip.AsSlice(), Port: int(port)}
		var canonical string
		if needCanonical {
			canonical = netip.AddrPortFrom(ip, port).String()
		}
		return addr, canonical, body[19:], nil
	case 3:
		target, payload, err := parseTarget(body)
		if err != nil {
			return nil, "", nil, err
		}
		canonical, err := CanonicalTarget(target)
		if err != nil {
			return nil, "", nil, err
		}
		return packetAddress(canonical), canonical, payload, nil
	default:
		return nil, "", nil, errProtocol
	}
}

func isAddrPort443(addr net.Addr, fallback packetAddress) bool {
	if addr == nil {
		return isQUICTarget(string(fallback))
	}
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		return udp.Port == 443
	}
	return isQUICTarget(addr.String())
}

func unwrapPacketConn(downstream net.PacketConn) net.PacketConn {
	for i := 0; i < 8 && downstream != nil; i++ {
		u, ok := downstream.(interface{ Upstream() any })
		if !ok {
			break
		}
		inner, ok := u.Upstream().(net.PacketConn)
		if !ok || inner == nil || inner == downstream {
			break
		}
		downstream = inner
	}
	return downstream
}
