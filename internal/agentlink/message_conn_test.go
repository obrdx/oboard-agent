package agentlink

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"testing"
)

func TestApplicationFramesSupportSharedMessageLimit(t *testing.T) {
	for _, kind := range []byte{frameTypeMessage, frameTypeRequest, frameTypeResponse} {
		var buf bytes.Buffer
		data := bytes.Repeat([]byte("x"), maxFramePayload+1)
		if err := writeFrame(&buf, frame{frameType: kind, payload: data}); err != nil {
			t.Fatal(err)
		}
		f, err := readFrame(&buf)
		if err != nil || len(f.payload) != len(data) {
			t.Fatalf("application frame truncated: %v", err)
		}
	}
	header := make([]byte, frameHeaderLen)
	header[0] = frameTypeMessage
	binary.BigEndian.PutUint32(header[2:], MaxMessageBytes+1)
	if _, err := readFrame(bytes.NewReader(header)); err != ErrFrameTooLarge {
		t.Fatal("oversize application frame accepted")
	}
	binary.BigEndian.PutUint32(header[2:], InteractiveMaxMessage*2+1)
	if _, err := readFrameLimited(bytes.NewReader(header), InteractiveMaxMessage*2); err != ErrFrameTooLarge {
		t.Fatal("terminal frame allocated before size check")
	}
}

func TestMessageConnReadsBufferedSessionReader(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	payload, err := json.Marshal(streamMessage{Kind: TextMessage, Data: []byte("hello")})
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	if err := writeFrame(&wire, frame{frameType: frameTypeMessage, flags: flagPayloadJSON, payload: payload}); err != nil {
		t.Fatal(err)
	}
	// Pre-populate Session.br so ReadMessage must read from Session.reader(),
	// not directly from Session.conn (which has no unread bytes).
	session := &Session{
		conn:    c1,
		br:      bufio.NewReader(bytes.NewReader(wire.Bytes())),
		pending: map[int64]chan *ResponseFrame{},
		closed:  make(chan struct{}),
	}
	mc := &MessageConn{Session: session}
	kind, data, err := mc.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage failed: %v", err)
	}
	if kind != TextMessage || string(data) != "hello" {
		t.Fatalf("got kind=%d data=%q", kind, data)
	}
}

func TestSessionRequestNoPendingLeakOnClosedOrMarshalError(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	session := &Session{
		conn:    c1,
		pending: map[int64]chan *ResponseFrame{},
		closed:  make(chan struct{}),
	}
	if _, err := session.Request(context.Background(), "/test", make(chan int), nil); err == nil {
		t.Fatal("expected marshal error for channel body")
	}
	session.pendingMu.Lock()
	pendingAfterMarshalErr := len(session.pending)
	session.pendingMu.Unlock()
	if pendingAfterMarshalErr != 0 {
		t.Fatalf("pending leaked after marshal error: %d", pendingAfterMarshalErr)
	}
	_ = session.Close()
	if _, err := session.Request(context.Background(), "/test", map[string]any{"ok": true}, nil); err == nil {
		t.Fatal("expected error on closed session")
	}
	session.pendingMu.Lock()
	pendingAfterClose := len(session.pending)
	session.pendingMu.Unlock()
	if pendingAfterClose != 0 {
		t.Fatalf("pending leaked on closed session: %d", pendingAfterClose)
	}
}
