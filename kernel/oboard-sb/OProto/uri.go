// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	PSKMethod  = "op1-aes128gcm"
	MTLSMethod = "op1-mtls"
)

var ErrShareURI = errors.New("invalid OProto share URI")

type PSKCredential struct {
	Handle             [8]byte
	Key                [16]byte
	ClientID, ServerID [16]byte
	Route, Grant       uint64
}

type ShareProfile struct {
	Method             string
	Server             string
	Transport          string
	Mux                string
	UDP                string
	UDPPort            uint16
	Name               string
	Credential         PSKCredential
	CertificateProfile [16]byte
}

func safeURIText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) == -1
}

func validShareAddress(authority string) (string, error) {
	target, err := CanonicalTarget(authority)
	if err != nil {
		return "", ErrShareURI
	}
	host, _, _ := net.SplitHostPort(target)
	if _, err := netip.ParseAddr(host); err != nil {
		// Reject all-numeric and hexadecimal IPv4 aliases interpreted by some resolvers.
		last := host[strings.LastIndex(host, ".")+1:]
		if _, err := strconv.ParseUint(last, 10, 64); err == nil {
			return "", ErrShareURI
		}
		if strings.HasPrefix(last, "0x") {
			if _, err := strconv.ParseUint(last[2:], 16, 64); err == nil {
				return "", ErrShareURI
			}
		}
	}
	return target, nil
}

func decodeShareQuery(raw string) (map[string]string, error) {
	params := make(map[string]string)
	if raw == "" {
		return params, nil
	}
	for _, entry := range strings.Split(raw, "&") {
		if strings.Count(entry, "=") != 1 {
			return nil, ErrShareURI
		}
		keyRaw, valueRaw, _ := strings.Cut(entry, "=")
		key, e1 := url.PathUnescape(keyRaw)
		value, e2 := url.PathUnescape(valueRaw)
		if e1 != nil || e2 != nil || !safeURIText(key) || !safeURIText(value) || value == "" || params[key] != "" {
			return nil, ErrShareURI
		}
		switch key {
		case "transport", "mux", "udp", "udp-port", "sid", "route", "grant":
		default:
			return nil, ErrShareURI
		}
		params[key] = value
	}
	return params, nil
}

func parseHexID(s string, out []byte) bool {
	return len(s) == len(out)*2 && s == strings.ToLower(s) && func() bool { _, err := hex.Decode(out, []byte(s)); return err == nil }()
}

func ParseShareURI(raw string) (ShareProfile, error) {
	var result ShareProfile
	if len(raw) > 4096 || strings.IndexFunc(raw, func(r rune) bool { return r > 127 || unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return result, ErrShareURI
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "oproto" || u.User == nil || u.Host == "" || u.Opaque != "" ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || u.ForceQuery && u.RawQuery == "" ||
		!safeURIText(u.Fragment) || len(u.Fragment) > 256 {
		return result, ErrShareURI
	}
	_, tail, valid := strings.Cut(raw, "://")
	if !valid {
		return result, ErrShareURI
	}
	authority := strings.SplitN(strings.SplitN(tail, "/", 2)[0], "?", 2)[0]
	authority = strings.SplitN(authority, "#", 2)[0]
	if strings.Count(authority, "@") != 1 || strings.Contains(authority, "%") {
		return result, ErrShareURI
	}
	server, err := validShareAddress(u.Host)
	if err != nil {
		return result, ErrShareURI
	}
	params, err := decodeShareQuery(u.RawQuery)
	if err != nil {
		return result, err
	}
	method := u.User.Username()
	token, ok := u.User.Password()
	if !ok || len(token) > 98 {
		return result, ErrShareURI
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != token {
		return result, ErrShareURI
	}
	result = ShareProfile{Method: method, Server: server, Transport: params["transport"], Mux: params["mux"], UDP: params["udp"], Name: u.Fragment}
	if result.Mux == "" {
		result.Mux = "auto"
	}
	switch result.Mux {
	case "off", "on", "auto":
	default:
		return ShareProfile{}, ErrShareURI
	}
	if result.UDP == "" {
		result.UDP = "auto"
	}
	c := &result.Credential
	switch method {
	case PSKMethod:
		if len(decoded) != 73 || decoded[0] != 1 || params["sid"] != "" || params["route"] != "" || params["grant"] != "" {
			return ShareProfile{}, ErrShareURI
		}
		if result.Transport == "" {
			result.Transport = "tcp"
		}
		if result.Transport != "tcp" {
			return ShareProfile{}, ErrShareURI
		}
		switch result.UDP {
		case "auto", "native", "uot", "off":
		default:
			return ShareProfile{}, ErrShareURI
		}
		copy(c.Handle[:], decoded[1:9])
		copy(c.Key[:], decoded[9:25])
		copy(c.ClientID[:], decoded[25:41])
		copy(c.ServerID[:], decoded[41:57])
		c.Route, c.Grant = binary.BigEndian.Uint64(decoded[57:65]), binary.BigEndian.Uint64(decoded[65:])
		if c.Handle == [8]byte{} || c.Key == [16]byte{} || c.ClientID == [16]byte{} {
			return ShareProfile{}, ErrShareURI
		}
		if value := params["udp-port"]; value != "" {
			port, err := strconv.ParseUint(value, 10, 16)
			if err != nil || port == 0 {
				return ShareProfile{}, ErrShareURI
			}
			result.UDPPort = uint16(port)
		}
	case MTLSMethod:
		if len(decoded) != 16 || result.Transport != "quic" || params["udp-port"] != "" || !parseHexID(params["sid"], c.ServerID[:]) {
			return ShareProfile{}, ErrShareURI
		}
		switch result.UDP {
		case "auto", "quic", "off":
		default:
			return ShareProfile{}, ErrShareURI
		}
		var route, grant [8]byte
		if !parseHexID(params["route"], route[:]) || !parseHexID(params["grant"], grant[:]) {
			return ShareProfile{}, ErrShareURI
		}
		c.Route, c.Grant = binary.BigEndian.Uint64(route[:]), binary.BigEndian.Uint64(grant[:])
		copy(result.CertificateProfile[:], decoded)
		if result.CertificateProfile == [16]byte{} {
			return ShareProfile{}, ErrShareURI
		}
	default:
		return ShareProfile{}, ErrShareURI
	}
	if c.Route == 0 || c.Grant == 0 || c.ServerID == [16]byte{} {
		return ShareProfile{}, ErrShareURI
	}
	return result, nil
}

func (p ShareProfile) ShareURI() (string, error) {
	c := p.Credential
	var credential []byte
	query := url.Values{}
	switch p.Method {
	case PSKMethod:
		credential = append([]byte{1}, c.Handle[:]...)
		credential = append(credential, c.Key[:]...)
		credential = append(credential, c.ClientID[:]...)
		credential = append(credential, c.ServerID[:]...)
		credential = binary.BigEndian.AppendUint64(credential, c.Route)
		credential = binary.BigEndian.AppendUint64(credential, c.Grant)
		if p.Transport != "" && p.Transport != "tcp" {
			return "", ErrShareURI
		}
		if p.UDPPort != 0 {
			query.Set("udp-port", strconv.Itoa(int(p.UDPPort)))
		}
	case MTLSMethod:
		if p.UDPPort != 0 || p.Transport != "" && p.Transport != "quic" {
			return "", ErrShareURI
		}
		credential = p.CertificateProfile[:]
		query.Set("transport", "quic")
		query.Set("sid", hex.EncodeToString(c.ServerID[:]))
		query.Set("route", hex.EncodeToString(binary.BigEndian.AppendUint64(nil, c.Route)))
		query.Set("grant", hex.EncodeToString(binary.BigEndian.AppendUint64(nil, c.Grant)))
	default:
		return "", ErrShareURI
	}
	if p.Mux != "" && p.Mux != "auto" {
		query.Set("mux", p.Mux)
	}
	if p.UDP != "" && p.UDP != "auto" {
		query.Set("udp", p.UDP)
	}
	target, err := validShareAddress(p.Server)
	if err != nil || !safeURIText(p.Name) {
		return "", ErrShareURI
	}
	u := url.URL{Scheme: "oproto", Host: target, Path: "/", User: url.UserPassword(p.Method, base64.RawURLEncoding.EncodeToString(credential)), RawQuery: query.Encode(), Fragment: p.Name}
	result := u.String()
	if _, err := ParseShareURI(result); err != nil {
		return "", err
	}
	return result, nil
}
