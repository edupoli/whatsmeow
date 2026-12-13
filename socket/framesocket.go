// Copyright (c) 2025 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package socket

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	waLog "go.mau.fi/whatsmeow/util/log"
	"go.mau.fi/whatsmeow/util/proxydial"
)

// frameConn is the byte stream below the Noise channel: a WebSocket for a
// companion, a plain TCP connection for a primary (mobile) device. Both carry
// the same prologue + 3-byte length framing.
type frameConn interface {
	Write(ctx context.Context, data []byte) error
	Read(ctx context.Context) ([]byte, error)
	Close(code websocket.StatusCode) error
}

type wsFrameConn struct {
	conn *websocket.Conn
	log  waLog.Logger
}

func (w *wsFrameConn) Write(ctx context.Context, data []byte) error {
	return w.conn.Write(ctx, websocket.MessageBinary, data)
}

func (w *wsFrameConn) Read(ctx context.Context) ([]byte, error) {
	for {
		msgType, data, err := w.conn.Read(ctx)
		if err != nil {
			return nil, err
		}
		if msgType != websocket.MessageBinary {
			w.log.Warnf("Got unexpected websocket message type %d", msgType)
			continue
		}
		return data, nil
	}
}

func (w *wsFrameConn) Close(code websocket.StatusCode) error {
	if code > 0 {
		return w.conn.Close(code, "")
	}
	return w.conn.CloseNow()
}

type tcpFrameConn struct {
	conn net.Conn
	lock sync.Mutex
}

func (t *tcpFrameConn) Write(ctx context.Context, data []byte) error {
	t.lock.Lock()
	defer t.lock.Unlock()
	if deadline, ok := ctx.Deadline(); ok {
		_ = t.conn.SetWriteDeadline(deadline)
	}
	_, err := t.conn.Write(data)
	return err
}

func (t *tcpFrameConn) Read(ctx context.Context) ([]byte, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = t.conn.SetReadDeadline(deadline)
	} else {
		_ = t.conn.SetReadDeadline(time.Time{})
	}
	buf := make([]byte, 64*1024)
	n, err := t.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (t *tcpFrameConn) Close(_ websocket.StatusCode) error {
	return t.conn.Close()
}

type FrameSocket struct {
	parentCtx context.Context
	cancelCtx context.Context
	cancel    context.CancelFunc
	log       waLog.Logger
	lock      sync.Mutex

	connLock sync.Mutex
	conn     frameConn

	URL         string
	HTTPHeaders http.Header
	HTTPClient  *http.Client

	// Mobile selects the primary-device transport: plain TCP to
	// g.whatsapp.net with the mobile prologue instead of the companion
	// WebSocket to web.whatsapp.com.
	Mobile     bool
	MobileAddr string
	// DialContext overrides the mobile TCP dialer (e.g. client.SetSOCKSProxy).
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)

	Frames chan []byte
	Header []byte

	onDisconnect atomic.Pointer[func(ctx context.Context, remote bool)]
	closed       atomic.Bool

	incomingLength int
	receivedLength int
	incoming       []byte
	partialHeader  []byte
}

func NewFrameSocket(log waLog.Logger, client *http.Client) *FrameSocket {
	return &FrameSocket{
		log:    log,
		Header: WAConnHeader,
		Frames: make(chan []byte),

		URL: URL,
		HTTPHeaders: http.Header{
			"Origin":        {Origin},
			"Cache-Control": {"no-cache"},
			"Pragma":        {"no-cache"},
		},
		HTTPClient: client,
	}
}

func (fs *FrameSocket) currentConn() frameConn {
	fs.connLock.Lock()
	defer fs.connLock.Unlock()
	return fs.conn
}

func (fs *FrameSocket) IsConnected() bool {
	return fs.currentConn() != nil
}

func (fs *FrameSocket) Close(code websocket.StatusCode) {
	fs.connLock.Lock()
	conn := fs.conn
	fs.conn = nil
	fs.connLock.Unlock()
	if conn == nil {
		return
	}

	fs.closed.Store(true)
	if err := conn.Close(code); err != nil {
		fs.log.Debugf("Error force closing socket: %v", err)
	}
	fs.cancel()
	fs.cancel = nil
	if onDisconnect := fs.onDisconnect.Swap(nil); onDisconnect != nil {
		go (*onDisconnect)(fs.parentCtx, code == 0)
	}
}

func (fs *FrameSocket) Connect(ctx context.Context) error {
	fs.lock.Lock()
	defer fs.lock.Unlock()
	if fs.IsConnected() {
		return ErrSocketAlreadyOpen
	}
	fs.parentCtx = ctx
	fs.cancelCtx, fs.cancel = context.WithCancel(ctx)

	var conn frameConn
	if fs.Mobile {
		address := fs.MobileAddr
		if address == "" {
			address = MobileHost
		}
		fs.log.Debugf("Dialing %s (mobile transport)", address)
		dial := fs.DialContext
		if dial == nil {
			dial = proxydial.DialContext
		}
		rawConn, err := dial(ctx, "tcp", address)
		if err != nil {
			fs.cancel()
			return fmt.Errorf("%w: %w", ErrDialFailed, err)
		}
		fs.Header = MobileConnHeader
		conn = &tcpFrameConn{conn: rawConn}
	} else {
		fs.log.Debugf("Dialing %s", fs.URL)
		wsConn, resp, err := websocket.Dial(ctx, fs.URL, fs.makeDialOptions())
		if err != nil {
			if resp != nil {
				err = ErrWithStatusCode{err, resp.StatusCode}
			}
			fs.cancel()
			return fmt.Errorf("%w: %w", ErrDialFailed, err)
		}
		wsConn.SetReadLimit(FrameMaxSize)
		conn = &wsFrameConn{conn: wsConn, log: fs.log}
	}

	fs.connLock.Lock()
	fs.conn = conn
	fs.connLock.Unlock()
	go fs.readPump(conn, ctx)
	return nil
}

func (fs *FrameSocket) Context() context.Context {
	return fs.cancelCtx
}

func (fs *FrameSocket) SendFrame(data []byte) error {
	conn := fs.currentConn()
	if conn == nil {
		return ErrSocketClosed
	}
	dataLength := len(data)
	if dataLength >= FrameMaxSize {
		return fmt.Errorf("%w (got %d bytes, max %d bytes)", ErrFrameTooLarge, len(data), FrameMaxSize)
	}

	headerLength := len(fs.Header)
	wholeFrame := make([]byte, headerLength+FrameLengthSize+dataLength)

	if fs.Header != nil {
		copy(wholeFrame[:headerLength], fs.Header)
		fs.Header = nil
	}

	wholeFrame[headerLength] = byte(dataLength >> 16)
	wholeFrame[headerLength+1] = byte(dataLength >> 8)
	wholeFrame[headerLength+2] = byte(dataLength)

	copy(wholeFrame[headerLength+FrameLengthSize:], data)
	return conn.Write(fs.cancelCtx, wholeFrame)
}

func (fs *FrameSocket) frameComplete() {
	data := fs.incoming
	fs.incoming = nil
	fs.partialHeader = nil
	fs.incomingLength = 0
	fs.receivedLength = 0
	select {
	case fs.Frames <- data:
	case <-fs.cancelCtx.Done():
	}
}

func (fs *FrameSocket) processData(msg []byte) {
	for len(msg) > 0 {
		if fs.partialHeader != nil {
			msg = append(fs.partialHeader, msg...)
			fs.partialHeader = nil
		}
		if fs.incoming == nil {
			if len(msg) >= FrameLengthSize {
				length := (int(msg[0]) << 16) + (int(msg[1]) << 8) + int(msg[2])
				fs.incomingLength = length
				msg = msg[FrameLengthSize:]
				fs.receivedLength = len(msg)
				if len(msg) >= length {
					fs.incoming = msg[:length]
					msg = msg[length:]
					fs.frameComplete()
				} else {
					fs.incoming = make([]byte, length)
					copy(fs.incoming, msg)
					msg = nil
				}
			} else {
				fs.log.Warnf("Received partial header (report if this happens often)")
				fs.partialHeader = msg
				msg = nil
			}
		} else {
			if fs.receivedLength+len(msg) >= fs.incomingLength {
				copy(fs.incoming[fs.receivedLength:], msg[:fs.incomingLength-fs.receivedLength])
				msg = msg[fs.incomingLength-fs.receivedLength:]
				fs.frameComplete()
			} else {
				copy(fs.incoming[fs.receivedLength:], msg)
				fs.receivedLength += len(msg)
				msg = nil
			}
		}
	}
}

func (fs *FrameSocket) readPump(conn frameConn, ctx context.Context) {
	fs.log.Debugf("Frame read pump starting %p", fs)
	defer func() {
		fs.log.Debugf("Frame read pump exiting %p", fs)
		go fs.Close(0)
	}()
	for {
		data, err := conn.Read(ctx)
		if err != nil {
			if !fs.closed.Load() && !errors.Is(ctx.Err(), context.Canceled) {
				fs.log.Errorf("Error reading from socket: %v", err)
			}
			return
		}
		fs.processData(data)
	}
}
