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
	settings     = 1
	open         = 3
	openOK       = 4
	openErr      = 5
	goAway       = 0x12
	paddingFrame = 0x14
	maxFlows     = 64
)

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
	target, err := targetBytes(r.Target)
	if err != nil {
		return nil, err
	}
	b := binary.BigEndian.AppendUint64(nil, r.Route)
	b = binary.BigEndian.AppendUint64(b, r.Grant)
	b = append(b, 1, 0, r.HopLimit, 0)
	if streamID == 0 {
		b[16], b[17] = 2, 3
		return append(b, target...), nil
	}
	return append(binary.BigEndian.AppendUint64(b, streamID), target...), nil
}

func parseOpen(b []byte) (Request, uint64, []byte, error) {
	if len(b) < 20 || b[18] == 0 || b[19] != 0 || binary.BigEndian.Uint64(b) == 0 || binary.BigEndian.Uint64(b[8:]) == 0 {
		return Request{}, 0, nil, errProtocol
	}
	var id uint64
	offset := 20
	switch {
	case b[16] == 1 && b[17] == 0 && len(b) >= 28:
		id = binary.BigEndian.Uint64(b[20:])
		if id == 0 || id >= 1<<62 || id%4 != 0 {
			return Request{}, 0, nil, errProtocol
		}
		offset = 28
	case b[16] == 2 && b[17] == 3:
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
	return Request{Route: binary.BigEndian.Uint64(b), Grant: binary.BigEndian.Uint64(b[8:]), HopLimit: b[18], Target: target}, id, initial, nil
}
