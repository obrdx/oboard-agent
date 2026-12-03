// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var errColdReplayDisabled = errors.New("OProto cold early execution is unavailable")

type coldReplayID struct {
	handle [8]byte
	salt   [16]byte
}

type ManagedConfig struct {
	URL   string `json:"url"`
	Token string `json:"token"`
	CAPEM string `json:"ca_pem,omitempty"`
}

type ManagedAuthority struct {
	config ManagedConfig
	http   *http.Client
	mu     sync.Mutex
	epoch  [16]byte
	until  time.Time
}

type authorityRequest struct {
	Operation string `json:"operation"`
	Handle    string `json:"handle"`
	Epoch     string `json:"epoch,omitempty"`
	Salt      string `json:"salt,omitempty"`
	Stamp     int64  `json:"stamp,omitempty"`
}

func NewManagedAuthority(config *ManagedConfig) (*ManagedAuthority, error) {
	if config == nil {
		return nil, nil
	}
	u, err := url.Parse(config.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" ||
		!strings.HasSuffix(u.Path, "/api/v1/agent/oproto") || len(config.Token) > 256 || config.Token == "" {
		return nil, errors.New("invalid OProto Controller authority")
	}
	client := &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if config.CAPEM != "" {
		roots := x509.NewCertPool()
		if len(config.CAPEM) > 65536 || !roots.AppendCertsFromPEM([]byte(config.CAPEM)) {
			return nil, errors.New("invalid OProto Controller CA")
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		client.Transport = transport
	}
	return &ManagedAuthority{config: *config, http: client}, nil
}

func (a *ManagedAuthority) exchange(ctx context.Context, command authorityRequest) ([16]byte, error) {
	body, err := json.Marshal(command)
	if err != nil {
		return [16]byte{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, a.config.URL, bytes.NewReader(body))
	if err != nil {
		return [16]byte{}, err
	}
	request.Header.Set("Authorization", "Bearer "+a.config.Token)
	request.Header.Set("Content-Type", "application/json")
	response, err := a.http.Do(request)
	if err != nil {
		return [16]byte{}, errColdReplayDisabled
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return [16]byte{}, nil
	}
	if response.StatusCode != http.StatusOK || command.Operation != "epoch" {
		return [16]byte{}, errColdReplayDisabled
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 33))
	if err != nil || len(raw) != 32 {
		return [16]byte{}, errColdReplayDisabled
	}
	var epoch [16]byte
	if _, err = hex.Decode(epoch[:], raw); err != nil {
		return [16]byte{}, errColdReplayDisabled
	}
	return epoch, nil
}

func (a *ManagedAuthority) start(ctx context.Context, handle [8]byte) {
	go func() {
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			epoch, _ := a.exchange(ctx, authorityRequest{Operation: "epoch", Handle: hex.EncodeToString(handle[:])})
			a.mu.Lock()
			a.epoch, a.until = epoch, time.Now().Add(3*time.Second)
			a.mu.Unlock()
			interval := 2 * time.Second
			if epoch == [16]byte{} {
				interval = 5 * time.Second
			}
			timer.Reset(interval)
		}
	}()
}

func (a *ManagedAuthority) clearEpoch(epoch [16]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.epoch == epoch {
		a.epoch = [16]byte{}
	}
}

func (a *ManagedAuthority) currentEpoch() [16]byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !time.Now().Before(a.until) {
		return [16]byte{}
	}
	return a.epoch
}

func (a *ManagedAuthority) verify(ctx context.Context, handle [8]byte) error {
	_, err := a.exchange(ctx, authorityRequest{Operation: "verify", Handle: hex.EncodeToString(handle[:])})
	return err
}

func (a *ManagedAuthority) accept(ctx context.Context, id coldReplayID, stamp int64, epoch [16]byte) error {
	_, err := a.exchange(ctx, authorityRequest{Operation: "accept", Handle: hex.EncodeToString(id.handle[:]),
		Epoch: hex.EncodeToString(epoch[:]), Salt: hex.EncodeToString(id.salt[:]), Stamp: stamp})
	return err
}
