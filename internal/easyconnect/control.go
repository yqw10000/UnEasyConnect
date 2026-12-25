package easyconnect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	diag "uneasyconnect/internal/diagnostic"
)

// Windows EasyConnect 7.6.7 SangforL3Vpn's TLS command channel uses
// different command numbers in each direction.
const (
	controlReconnect = 1
	controlHeartbeat = 3

	controlAssignIP     = 0
	controlReset        = 3
	controlRecovered    = 4
	controlShutdown     = 8
	controlKick         = 14
	controlHeartbeatAck = 15
)

var errControlIPChanged = fmt.Errorf("VPN control channel changed virtual IP: %w", net.ErrClosed)

// A TIMQ session change invalidates the old command stream, including any
// outstanding reconnect request. Closing outside the lock wakes the reader.
func (t *Tunnel) switchControlSession(next string) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	copy(t.controlToken[32:], next)
	old := t.control
	t.control = nil
	t.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

func (t *Tunnel) controlConn() net.Conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.control
}

// The initial allocation response has already been consumed by OpenTunnel.
// Only the command connection is replaced here; the IP and packet streams
// belong to the existing tunnel.
func (t *Tunnel) runControl(ctx context.Context) error {
	for {
		err := net.ErrClosed
		if conn := t.controlConn(); conn != nil {
			err = t.serveControl(ctx, conn)
			conn.Close()
		}
		// A complete logout can race a data-channel EOF and tunnel close.
		// Ignore it only when TIMQ already retired this session's socket.
		if errors.Is(err, ErrSessionTerminated) && t.controlConn() != nil {
			diag.Printf(ctx, "easyconnect.control disconnected result=server_logout")
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if t.dialControl == nil {
			return err
		}
		diag.Printf(ctx, "easyconnect.control disconnected result=%s", diag.Result(err))
		for attempt := 1; attempt <= 3; attempt++ {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
			}
			err = t.reconnectControl(ctx)
			diag.Printf(ctx, "easyconnect.control reconnect attempt=%d result=%s", attempt, diag.Result(err))
			if !retryControl(err) {
				break
			}
		}
		if err != nil {
			return fmt.Errorf("VPN control channel recovery failed: %w", err)
		}
	}
}

// A changed IP requires reopening the whole tunnel. A gateway rejection or
// certificate failure must also reach the session owner without another dial.
func retryControl(err error) bool {
	if err == nil || errors.Is(err, errControlIPChanged) {
		return false
	}
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.ErrShortWrite)
}

func (t *Tunnel) serveControl(ctx context.Context, conn net.Conn) error {
	defer arm(ctx, conn)()
	var frame [36]byte
	used := 0
	for {
		// Windows waits 60 half-second idle polls before sending a probe.
		// Replies may be fragmented across a probe, or absent on idle gateways.
		if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return err
		}
		n, err := io.ReadFull(conn, frame[used:])
		used += n
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var network net.Error
			if !errors.As(err, &network) || !network.Timeout() {
				return err
			}
			err = t.sendControl(conn, controlHeartbeat)
			diag.Printf(ctx, "easyconnect.control heartbeat result=%s", diag.Result(err))
			if err != nil {
				return err
			}
			continue
		}
		used = 0
		switch binary.LittleEndian.Uint32(frame[:4]) {
		case controlHeartbeatAck:
			diag.Printf(ctx, "easyconnect.control heartbeat_ack")
		case controlShutdown, controlKick:
			return ErrSessionTerminated
		case controlReset:
			return net.ErrClosed
		default:
			// Other notifications do not invalidate an established tunnel.
			diag.Printf(ctx, "easyconnect.control command=other")
		}
	}
}

func (t *Tunnel) sendControl(conn net.Conn, command uint32) error {
	var msg [64]byte
	binary.LittleEndian.PutUint32(msg[:4], command)
	token := t.currentToken()
	copy(msg[4:52], token[:])
	if command == controlReconnect {
		ip := t.IP.As4()
		binary.LittleEndian.PutUint32(msg[60:], binary.BigEndian.Uint32(ip[:]))
	}
	if err := conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		return err
	}
	n, err := conn.Write(msg[:])
	if err == nil && n != len(msg) {
		return io.ErrShortWrite
	}
	return err
}

func (t *Tunnel) reconnectControl(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := t.dialControl(ctx)
	if err != nil {
		return err
	}
	// Publish before sending so session rotation or Close can interrupt
	// a pending acknowledgement even if the previous socket is gone.
	t.mu.Lock()
	if t.closed || ctx.Err() != nil {
		t.mu.Unlock()
		conn.Close()
		return net.ErrClosed
	}
	t.control = conn
	t.mu.Unlock()
	defer arm(ctx, conn)()
	if err = t.sendControl(conn, controlReconnect); err == nil {
		err = readControlAck(conn, t.IP)
	}
	if t.controlConn() == nil {
		// The reply belongs to a superseded session. The outer loop will
		// start a fresh recovery for the new session.
		return nil
	}
	if err != nil {
		conn.Close()
	}
	return err
}

func readControlAck(r io.Reader, ip netip.Addr) error {
	var frame [36]byte
	if _, err := io.ReadFull(r, frame[:]); err != nil {
		return err
	}
	switch command := binary.LittleEndian.Uint32(frame[:4]); command {
	case controlRecovered:
		return nil
	case controlAssignIP:
		if netip.AddrFrom4([4]byte(frame[4:8])) != ip {
			return errControlIPChanged
		}
		return nil
	case controlShutdown, controlKick:
		return ErrSessionTerminated
	case controlReset:
		return net.ErrClosed
	default:
		if command > 255 {
			return errors.New("invalid VPN control channel response")
		}
		return &ChannelRejectedError{Code: byte(command)}
	}
}
