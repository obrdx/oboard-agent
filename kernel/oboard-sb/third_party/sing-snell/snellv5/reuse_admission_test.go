package snellv5

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/multipsk"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func TestServerReuseUnknownCommandReleasesAdmission(t *testing.T) {
	var barrier sync.RWMutex
	svc := &Service{
		admit: func(ctx context.Context) (context.Context, error) {
			if !barrier.TryRLock() {
				return nil, errors.New("barrier locked")
			}
			return multipsk.WithRelease(ctx, barrier.RUnlock), nil
		},
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	session := &serverReuseSession[struct{}]{
		Conn:    server,
		service: svc,
	}
	record := buf.NewSize(16)
	err := session.Serve(context.Background(), M.ParseSocksaddr("192.0.2.1:1234"), nil, record, snell.Request{Command: 0xfe})
	if !errors.Is(err, snell.ErrUnsupportedCommand) {
		t.Fatalf("expected ErrUnsupportedCommand, got %v", err)
	}
	if !barrier.TryLock() {
		t.Fatal("admission RLock leaked on unsupported command")
	}
	barrier.Unlock()
}
