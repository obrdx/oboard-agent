// SPDX-License-Identifier: GPL-3.0-or-later

package oproto

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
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

const (
	managedDefaultLeaseTTL = 15 * time.Second
	managedInitialWait     = 2 * time.Second
)

type coldReplayID struct {
	handle [8]byte
	salt   [16]byte
}

type ManagedConfig struct {
	URL   string `json:"url"`
	Token string `json:"token"`
	CAPEM string `json:"ca_pem,omitempty"`
}

type authorityRequest struct {
	Operation string `json:"operation"`
	Handle    string `json:"handle"`
	BootEpoch string `json:"boot_epoch,omitempty"`
	KnownSeq  uint64 `json:"known_seq,omitempty"`
}

type authorityResponse struct {
	Seq             uint64 `json:"seq"`
	Cold0RTTEnabled bool   `json:"cold_0rtt_enabled"`
	LinkEpoch       string `json:"link_epoch,omitempty"`
	LeaseTTLMs      int64  `json:"lease_ttl_ms"`
}

type receiverHandleState struct {
	bootEpoch   [16]byte
	linkEpoch   [16]byte
	coldEnabled bool
	verified    bool
	revoked     bool
	leaseUntil  time.Time
	lastWall    time.Time
	lastSweep   time.Time
	accepted    map[[24]byte]int64
	ready       chan struct{}
	readyOnce   sync.Once
	wake        chan struct{}
}

func (s *receiverHandleState) markReady() {
	s.readyOnce.Do(func() { close(s.ready) })
}

func (s *receiverHandleState) triggerWake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

type ManagedAuthority struct {
	config ManagedConfig
	http   *http.Client

	mu         sync.Mutex
	epoch      [16]byte
	until      time.Time
	senderWake chan struct{}
	receivers  map[[8]byte]*receiverHandleState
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
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.MaxIdleConnsPerHost = 4
	transport.IdleConnTimeout = 60 * time.Second
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, Time: currentTime}
	if config.CAPEM != "" {
		roots := x509.NewCertPool()
		if len(config.CAPEM) > 65536 || !roots.AppendCertsFromPEM([]byte(config.CAPEM)) {
			return nil, errors.New("invalid OProto Controller CA")
		}
		tlsConfig.RootCAs = roots
	}
	transport.TLSClientConfig = tlsConfig
	client := &http.Client{
		Timeout:       6 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &ManagedAuthority{
		config:     *config,
		http:       client,
		senderWake: make(chan struct{}, 1),
		receivers:  make(map[[8]byte]*receiverHandleState),
	}, nil
}

var (
	errAuthorityRevoked  = errors.New("OProto Controller authority rejected generation or handle")
	errAuthorityNoChange = errors.New("OProto Controller authority returned no content")
)

func (a *ManagedAuthority) exchange(ctx context.Context, command authorityRequest) (authorityResponse, error) {
	body, err := json.Marshal(command)
	if err != nil {
		return authorityResponse{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, a.config.URL, bytes.NewReader(body))
	if err != nil {
		return authorityResponse{}, err
	}
	request.Header.Set("Authorization", "Bearer "+a.config.Token)
	request.Header.Set("Content-Type", "application/json")
	response, err := a.http.Do(request)
	if err != nil {
		return authorityResponse{}, errColdReplayDisabled
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 256))
		return authorityResponse{}, errAuthorityRevoked
	}
	if response.StatusCode == http.StatusNoContent {
		return authorityResponse{}, errAuthorityNoChange
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 256))
		return authorityResponse{}, errColdReplayDisabled
	}
	var out authorityResponse
	dec := json.NewDecoder(io.LimitReader(response.Body, 1024))
	if err := dec.Decode(&out); err != nil {
		return authorityResponse{}, errColdReplayDisabled
	}
	return out, nil
}

func decodeEpochHex(s string) ([16]byte, bool) {
	if len(s) != 32 {
		return [16]byte{}, false
	}
	var out [16]byte
	if _, err := hex.Decode(out[:], []byte(s)); err != nil {
		return [16]byte{}, false
	}
	return out, out != [16]byte{}
}

// start runs the sender background long-poll that keeps the live cold 0-RTT epoch
// synchronized with the Controller without touching the Controller per link.
func (a *ManagedAuthority) start(ctx context.Context, handle [8]byte) {
	go func() {
		handleHex := hex.EncodeToString(handle[:])
		var knownSeq uint64
		for {
			if ctx.Err() != nil {
				return
			}
			resp, err := a.exchange(ctx, authorityRequest{
				Operation: "epoch",
				Handle:    handleHex,
				KnownSeq:  knownSeq,
			})
			now := time.Now()
			if err == nil {
				knownSeq = resp.Seq
				ttl := time.Duration(resp.LeaseTTLMs) * time.Millisecond
				if ttl <= 0 {
					ttl = managedDefaultLeaseTTL
				}
				var epoch [16]byte
				if resp.Cold0RTTEnabled {
					if parsed, ok := decodeEpochHex(resp.LinkEpoch); ok {
						epoch = parsed
					}
				}
				a.mu.Lock()
				a.epoch = epoch
				a.until = now.Add(ttl)
				a.mu.Unlock()
				// Drain any stale wake signal before starting the next long-poll.
				select {
				case <-a.senderWake:
					knownSeq = 0
				default:
				}
				continue
			}
			if errors.Is(err, errAuthorityNoChange) {
				timer := time.NewTimer(250 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-a.senderWake:
					timer.Stop()
					knownSeq = 0
				case <-timer.C:
				}
				continue
			}
			knownSeq = 0
			if errors.Is(err, errAuthorityRevoked) {
				a.mu.Lock()
				a.epoch = [16]byte{}
				a.until = time.Time{}
				a.mu.Unlock()
			}
			delay := 250 * time.Millisecond
			if !errors.Is(err, errAuthorityRevoked) {
				delay = 500 * time.Millisecond
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-a.senderWake:
				timer.Stop()
			case <-timer.C:
			}
		}
	}()
}

func (a *ManagedAuthority) clearEpoch(epoch [16]byte) {
	a.mu.Lock()
	if a.epoch == epoch {
		a.epoch = [16]byte{}
	}
	a.mu.Unlock()
	select {
	case a.senderWake <- struct{}{}:
	default:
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

// StartReceiver registers each configured receive handle's fresh in-memory boot_epoch
// with the Controller and maintains a local policy lease in the background so cold links
// perform zero online Controller round trips on the data path.
func (a *ManagedAuthority) StartReceiver(ctx context.Context, handles [][8]byte) {
	if a == nil {
		return
	}
	a.mu.Lock()
	states := make([]struct {
		handle [8]byte
		state  *receiverHandleState
	}, 0, len(handles))
	for _, h := range handles {
		if _, exists := a.receivers[h]; exists {
			continue
		}
		var boot [16]byte
		_, _ = rand.Read(boot[:])
		st := &receiverHandleState{
			bootEpoch: boot,
			accepted:  make(map[[24]byte]int64),
			ready:     make(chan struct{}),
			wake:      make(chan struct{}, 1),
		}
		a.receivers[h] = st
		states = append(states, struct {
			handle [8]byte
			state  *receiverHandleState
		}{h, st})
	}
	a.mu.Unlock()
	for _, item := range states {
		go a.runReceiverSync(ctx, item.handle, item.state)
	}
}

func (a *ManagedAuthority) runReceiverSync(ctx context.Context, handle [8]byte, st *receiverHandleState) {
	defer st.markReady()
	handleHex := hex.EncodeToString(handle[:])
	var knownSeq uint64
	for {
		if ctx.Err() != nil {
			return
		}
		a.mu.Lock()
		boot := st.bootEpoch
		a.mu.Unlock()
		resp, err := a.exchange(ctx, authorityRequest{
			Operation: "sync",
			Handle:    handleHex,
			BootEpoch: hex.EncodeToString(boot[:]),
			KnownSeq:  knownSeq,
		})
		now := time.Now()
		if err == nil {
			ttl := time.Duration(resp.LeaseTTLMs) * time.Millisecond
			if ttl <= 0 {
				ttl = managedDefaultLeaseTTL
			}
			var epoch [16]byte
			if resp.Cold0RTTEnabled {
				if parsed, ok := decodeEpochHex(resp.LinkEpoch); ok {
					epoch = parsed
				}
			}
			a.mu.Lock()
			if st.bootEpoch == boot {
				if st.linkEpoch != epoch || !resp.Cold0RTTEnabled {
					clear(st.accepted)
				}
				st.linkEpoch = epoch
				st.coldEnabled = resp.Cold0RTTEnabled && epoch != [16]byte{}
				st.verified = true
				st.revoked = false
				st.leaseUntil = now.Add(ttl)
				knownSeq = resp.Seq
			} else {
				// bootEpoch rotated concurrently due to local clock rollback; immediately re-register.
				knownSeq = 0
			}
			a.mu.Unlock()
			st.markReady()
			select {
			case <-st.wake:
				knownSeq = 0
			default:
			}
			continue
		}
		if errors.Is(err, errAuthorityNoChange) {
			st.markReady()
			timer := time.NewTimer(250 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-st.wake:
				timer.Stop()
				knownSeq = 0
			case <-timer.C:
			}
			continue
		}
		knownSeq = 0
		if errors.Is(err, errAuthorityRevoked) {
			a.mu.Lock()
			st.verified = false
			st.revoked = true
			st.coldEnabled = false
			st.linkEpoch = [16]byte{}
			st.leaseUntil = time.Time{}
			clear(st.accepted)
			a.mu.Unlock()
			st.markReady()
		} else {
			// Allow startup caller to proceed if Controller is temporarily unreachable
			// (it will fail closed since verified == false).
			st.markReady()
		}
		delay := 250 * time.Millisecond
		if !errors.Is(err, errAuthorityRevoked) {
			delay = 500 * time.Millisecond
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-st.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (a *ManagedAuthority) getReceiverState(ctx context.Context, handle [8]byte) (*receiverHandleState, error) {
	a.mu.Lock()
	st := a.receivers[handle]
	a.mu.Unlock()
	if st == nil {
		// Fallback lazy registration when ServeManagedTCP is called directly in tests without StartReceiver.
		a.StartReceiver(ctx, [][8]byte{handle})
		a.mu.Lock()
		st = a.receivers[handle]
		a.mu.Unlock()
		if st == nil {
			return nil, errColdReplayDisabled
		}
	}
	select {
	case <-st.ready:
		return st, nil
	default:
	}
	timer := time.NewTimer(managedInitialWait)
	defer timer.Stop()
	select {
	case <-st.ready:
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, errColdReplayDisabled
	}
}

// verify validates the receive generation locally from the background-maintained lease.
func (a *ManagedAuthority) verify(ctx context.Context, handle [8]byte) error {
	st, err := a.getReceiverState(ctx, handle)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if st.revoked || !st.verified || !time.Now().Before(st.leaseUntil) {
		return errColdReplayDisabled
	}
	return nil
}

// accept validates a cold 0-RTT early OPEN strictly in memory against the live
// receiver-bound epoch, wall-clock window, rollback fence, and local replay ledger.
func (a *ManagedAuthority) accept(ctx context.Context, id coldReplayID, stamp int64, epoch [16]byte) error {
	st, err := a.getReceiverState(ctx, id.handle)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	wall := currentTime().Round(0)
	if !st.lastWall.IsZero() && wall.Before(st.lastWall) {
		// Local wall-clock rollback invalidates all prior 0-RTT epochs immediately.
		_, _ = rand.Read(st.bootEpoch[:])
		st.linkEpoch = [16]byte{}
		st.coldEnabled = false
		clear(st.accepted)
		st.lastWall = wall
		st.triggerWake()
		return errColdReplayDisabled
	}
	st.lastWall = wall
	if st.revoked || !st.verified || !now.Before(st.leaseUntil) || !st.coldEnabled ||
		st.linkEpoch == [16]byte{} || subtle.ConstantTimeCompare(epoch[:], st.linkEpoch[:]) != 1 {
		return errColdReplayDisabled
	}
	if stamp < wall.Unix()-30 || stamp > wall.Unix()+30 {
		return errColdReplayDisabled
	}
	if now.Sub(st.lastSweep) >= time.Second {
		for key, expires := range st.accepted {
			if wall.Unix() > expires {
				delete(st.accepted, key)
			}
		}
		st.lastSweep = now
	}
	var key [24]byte
	copy(key[:8], id.handle[:])
	copy(key[8:], id.salt[:])
	if _, exists := st.accepted[key]; exists || len(st.accepted) >= 65536 {
		return errColdReplayDisabled
	}
	st.accepted[key] = stamp + 30
	return nil
}
