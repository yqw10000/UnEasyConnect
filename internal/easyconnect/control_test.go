package easyconnect

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func testControlFrame(command uint32) []byte {
	frame := make([]byte, 36)
	binary.LittleEndian.PutUint32(frame, command)
	return frame
}

func TestControlHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		tunnel := &Tunnel{control: client}
		defer tunnel.Close()
		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- tunnel.runControl(t.Context()) }()
		// A partial frame must not desynchronize the next command when
		// a read deadline fires in the middle of it.
		ack := testControlFrame(15)
		if _, err := server.Write(ack[:3]); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			token := [48]byte{0: 1, 31: 2, 32: 3, 47: byte(4 + i)}
			tunnel.mu.Lock()
			tunnel.controlToken = token
			tunnel.mu.Unlock()
			var got, want [64]byte
			want[0] = 3
			copy(want[4:52], token[:])
			if _, err := io.ReadFull(server, got[:]); err != nil || got != want {
				t.Fatalf("invalid heartbeat %d, err=%v", i, err)
			}
			if elapsed := time.Since(start); elapsed != time.Duration(i+1)*30*time.Second {
				t.Fatalf("wrong heartbeat timing %v", elapsed)
			}
		}
		// A future command whose low byte matches SHUTDOWN isn't SHUTDOWN.
		rest := append(ack[3:], testControlFrame(0x108)...)
		rest = append(rest, testControlFrame(14)...)
		if _, err := server.Write(rest); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrSessionTerminated) {
			t.Fatalf("unexpected kick result: %v", err)
		}
	})
}

func TestControlReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old, first := net.Pipe()
		defer first.Close()
		client, server := net.Pipe()
		defer server.Close()
		tunnel := &Tunnel{control: old, IP: netip.MustParseAddr("10.11.12.13"), controlToken: [48]byte{0: 1, 47: 2}}
		defer tunnel.Close()
		attempts := 0
		tunnel.dialControl = func(context.Context) (net.Conn, error) {
			attempts++
			if attempts == 1 {
				return nil, io.EOF
			}
			return client, nil
		}
		start := time.Now()
		done := make(chan error, 1)
		go func() { done <- tunnel.runControl(t.Context()) }()
		if _, err := first.Write(testControlFrame(3)); err != nil {
			t.Fatal(err)
		}
		var req [64]byte
		if _, err := io.ReadFull(server, req[:]); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != 10*time.Second {
			t.Fatal("unexpected control reconnect backoff", elapsed)
		}
		if req != [64]byte{0: 1, 4: 1, 51: 2, 60: 13, 61: 12, 62: 11, 63: 10} {
			t.Error("wrong reconnect request")
		}
		if _, err := server.Write(append(testControlFrame(4), testControlFrame(8)...)); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrSessionTerminated) || attempts != 2 || tunnel.control != client {
			t.Fatalf("shutdown after recovery: err=%v attempts=%d", err, attempts)
		}
	})
}

func TestControlSessionSwitch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old, first := net.Pipe()
		defer first.Close()
		pending, second := net.Pipe()
		defer second.Close()
		client, third := net.Pipe()
		defer third.Close()
		var token [48]byte
		copy(token[:32], "original-prefix")
		copy(token[32:], "session000000000")
		tunnel := &Tunnel{control: old, IP: netip.MustParseAddr("10.11.12.13"), controlToken: token}
		defer tunnel.Close()
		conns := []net.Conn{pending, client}
		tunnel.dialControl = func(context.Context) (net.Conn, error) {
			if len(conns) == 0 {
				t.Error("unexpected extra dial")
				return nil, io.EOF
			}
			conn := conns[0]
			conns = conns[1:]
			return conn, nil
		}
		done := make(chan error, 1)
		go func() { done <- tunnel.runControl(t.Context()) }()
		synctest.Wait()
		checkSwitch := func(next string, previous, current net.Conn) {
			t.Helper()
			start := time.Now()
			tunnel.switchControlSession(next)
			if _, err := previous.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("previous connection still active: %v", err)
			}
			var req [64]byte
			if _, err := io.ReadFull(current, req[:]); err != nil {
				t.Fatal(err)
			}
			copy(token[32:], next)
			if elapsed := time.Since(start); elapsed != 5*time.Second || req[0] != 1 || [48]byte(req[4:52]) != token {
				t.Fatalf("wrong reconnect token or timing after switch, elapsed=%v", elapsed)
			}
		}
		checkSwitch("session000000001", first, second)
		// The next session arrives while waiting for the previous reply.
		checkSwitch("session000000002", second, third)
		if _, err := third.Write(append(testControlFrame(4), testControlFrame(14)...)); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrSessionTerminated) {
			t.Fatal(err)
		}
	})
}

func TestControlReconnectResponses(t *testing.T) {
	ip := netip.MustParseAddr("10.1.2.3")
	same := testControlFrame(0)
	copy(same[4:8], ip.AsSlice())
	for _, tc := range []struct {
		frame []byte
		err   error
		retry bool
	}{
		{same, nil, false},
		{same[:35], io.ErrUnexpectedEOF, true},
		{testControlFrame(0), net.ErrClosed, false},
		{testControlFrame(3), net.ErrClosed, true},
		{testControlFrame(4), nil, false},
		{testControlFrame(8), ErrSessionTerminated, false},
		{testControlFrame(14), ErrSessionTerminated, false},
	} {
		err := readControlAck(oneByteReader{bytes.NewReader(tc.frame)}, ip)
		if !errors.Is(err, tc.err) || retryControl(err) != tc.retry {
			t.Fatalf("response %d length %d: got %v (retry %v), want %v (retry %v)", tc.frame[0], len(tc.frame), err, retryControl(err), tc.err, tc.retry)
		}
	}
	var rejected *ChannelRejectedError
	if err := readControlAck(bytes.NewReader(testControlFrame(7)), ip); !errors.As(err, &rejected) || rejected.Code != 7 || retryControl(err) {
		t.Fatalf("busy gateway: %v", err)
	}
}

func TestControlBlockedHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		attempts := 0
		tunnel := &Tunnel{control: client, dialControl: func(context.Context) (net.Conn, error) {
			attempts++
			return nil, io.EOF
		}}
		defer tunnel.Close()
		// The first complete acknowledgement restarts the idle timer.
		start := time.Now()
		go func() {
			time.Sleep(10 * time.Second)
			if _, err := server.Write(testControlFrame(15)); err != nil {
				t.Error(err)
			}
		}()
		if err := tunnel.runControl(t.Context()); !errors.Is(err, io.EOF) || attempts != 3 {
			t.Fatalf("recovery result: err=%v attempts=%d", err, attempts)
		}
		if elapsed := time.Since(start); elapsed != 55*time.Second+500*time.Millisecond {
			t.Fatalf("unexpected probe timeout and recovery delay %v", elapsed)
		}
	})
}

func TestControlCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		ctx, cancel := context.WithCancel(t.Context())
		tunnel := &Tunnel{control: client, cancel: cancel, dialControl: func(context.Context) (net.Conn, error) {
			t.Error("reconnected after close")
			return nil, io.EOF
		}}
		done := make(chan error, 1)
		go func() { done <- tunnel.runControl(ctx) }()
		synctest.Wait()
		tunnel.Close()
		tunnel.switchControlSession("session000000001")
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if tunnel.currentToken() != [48]byte{} {
			t.Fatal("session changed after close")
		}
	})
}

type cancelOnControlRead struct {
	net.Conn
	cancel context.CancelFunc
}

func (c cancelOnControlRead) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.cancel()
	return n, err
}

func TestControlLogoutRacesCancellation(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tunnel := &Tunnel{control: cancelOnControlRead{client, cancel}}
	defer tunnel.Close()
	done := make(chan error, 1)
	go func() { done <- tunnel.runControl(ctx) }()
	if _, err := server.Write(testControlFrame(8)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrSessionTerminated) {
		t.Fatalf("lost gateway logout during cancellation: %v", err)
	}
}
