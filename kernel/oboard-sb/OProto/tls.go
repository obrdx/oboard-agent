// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
)

type TLSFiles struct {
	Certificate string `json:"certificate_path"`
	Key         string `json:"key_path"`
	CA          string `json:"ca_path"`
}

func (f TLSFiles) Load(serverName string) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(f.Certificate, f.Key)
	if err != nil {
		return nil, errors.New("cannot load OProto certificate and key")
	}
	pem, err := os.ReadFile(f.CA)
	if err != nil {
		return nil, errors.New("cannot read OProto CA certificate")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid OProto CA certificate")
	}
	return &tls.Config{Certificates: []tls.Certificate{certificate}, ClientCAs: pool, RootCAs: pool, ServerName: serverName}, nil
}

// CertificateProfile resolves a share reference exclusively against local configuration.
type CertificateProfile struct {
	TLS        TLSFiles `json:"tls"`
	ServerName string   `json:"server_name"`
	ServerID   string   `json:"server_id"`
}

var ErrCertificateProfileNotFound = errors.New("CREDENTIAL_PROFILE_NOT_FOUND")

func (p ShareProfile) ResolveCertificate(profiles map[string]CertificateProfile) (*tls.Config, error) {
	if p.Method != MTLSMethod {
		return nil, ErrShareURI
	}
	name := base64.RawURLEncoding.EncodeToString(p.CertificateProfile[:])
	local, found := profiles[name]
	if !found {
		return nil, ErrCertificateProfileNotFound
	}
	expected := hex.EncodeToString(p.Credential.ServerID[:])
	if local.ServerID != expected || local.ServerName == "" {
		return nil, errors.New("OProto share server identity does not match local certificate profile")
	}
	config, err := local.TLS.Load(local.ServerName)
	if err != nil {
		return nil, err
	}
	config.VerifyConnection = func(state tls.ConnectionState) error { return verifyNodeIdentity(state, expected) }
	return config, nil
}

func verifyNodeIdentity(state tls.ConnectionState, expected string) error {
	if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return errors.New("OProto server certificate was not verified")
	}
	for _, identity := range state.PeerCertificates[0].URIs {
		if identity.String() == "urn:oboard:oproto:node:"+expected {
			return nil
		}
	}
	return errors.New("OProto server certificate does not contain the configured node identity")
}
