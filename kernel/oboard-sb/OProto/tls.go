// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"crypto/tls"
	"crypto/x509"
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
