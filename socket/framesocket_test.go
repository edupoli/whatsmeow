package socket

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	waLog "go.mau.fi/whatsmeow/util/log"
)

// TestRawFrameSocket checks the mobile transport writes the prologue once, then
// 3-byte length framed payloads, and reads the same framing back.
func TestRawFrameSocket(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer serverSide.Close()

	fs := NewFrameSocket(waLog.Noop, nil)
	fs.RawDial = func(context.Context) (net.Conn, error) { return clientSide, nil }
	fs.Header = []byte{'W', 'A', 5, 3}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := fs.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}

	go func() {
		header := make([]byte, 4)
		if _, err := io.ReadFull(serverSide, header); err != nil {
			t.Errorf("read header: %v", err)
			return
		}
		if string(header) != "WA\x05\x03" {
			t.Errorf("header = %v", header)
		}
		length := make([]byte, 3)
		if _, err := io.ReadFull(serverSide, length); err != nil {
			t.Errorf("read length: %v", err)
			return
		}
		payload := make([]byte, int(length[0])<<16|int(length[1])<<8|int(length[2]))
		if _, err := io.ReadFull(serverSide, payload); err != nil {
			t.Errorf("read payload: %v", err)
			return
		}
		if string(payload) != "hello" {
			t.Errorf("payload = %q", payload)
		}
		_, _ = serverSide.Write([]byte{0, 0, 4, 'p', 'o', 'n', 'g'})
	}()

	if err := fs.SendFrame([]byte("hello")); err != nil {
		t.Fatalf("send: %v", err)
	}

	select {
	case frame := <-fs.Frames:
		if string(frame) != "pong" {
			t.Fatalf("frame = %q", frame)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for frame")
	}
}
