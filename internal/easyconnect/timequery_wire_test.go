package easyconnect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

const wireTestSession = "0123456789abcdef"

type timeQueryWireConn struct {
	net.Conn
	r       *bytes.Reader
	request []byte
	reply   []byte
	badTick bool
	short   bool
}

func (c *timeQueryWireConn) Write(p []byte) (int, error) {
	c.request = bytes.Clone(p)
	if c.short {
		return len(p) - 1, nil
	}
	copy(c.reply[8:12], p[8:12])
	if c.badTick {
		c.reply[11] ^= 1
	}
	c.r = bytes.NewReader(c.reply)
	return len(p), nil
}

func (c *timeQueryWireConn) Read(p []byte) (int, error) {
	return c.r.Read(p[:min(7, len(p))]) // Split both the header and the announcement.
}

func newWireReply(kind uint32) *timeQueryWireConn {
	c := &timeQueryWireConn{reply: make([]byte, 60)}
	copy(c.reply, "ACKQ")
	binary.BigEndian.PutUint32(c.reply[4:8], kind)
	return c
}

func TestTimeQueryWireExchange(t *testing.T) {
	for _, tc := range []struct {
		name        string
		requestKind uint32
		replyKind   uint32
	}{
		{"connect", 4, 5},
		{"active", 1, 1},
		{"idle", 3, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newWireReply(tc.replyKind)
			want := timeQueryReply{kind: tc.replyKind}
			if tc.requestKind != 4 {
				want.remaining = 3600
				want.fluxUp = 0x1122334455667788
				want.fluxDown = 0x778899aabbccddee
				binary.BigEndian.PutUint32(c.reply[12:16], want.remaining)
				binary.BigEndian.PutUint64(c.reply[40:48], want.fluxUp)
				binary.BigEndian.PutUint64(c.reply[48:56], want.fluxDown)
			}
			binary.BigEndian.PutUint32(c.reply[56:], 9)
			c.reply = append(c.reply, "broadcastNEXT"...)
			var got timeQueryReply
			var err error
			if tc.requestKind == 4 {
				got, err = timeQueryHandshake(c, wireTestSession)
			} else {
				got, err = timeQueryExchange(c, wireTestSession, tc.requestKind == 1)
			}
			if err != nil || got != want {
				t.Fatalf("reply mismatch: %+v, %v", got, err)
			}
			p := c.request
			if len(p) != 28 || string(p[:4]) != "TIMQ" || binary.BigEndian.Uint32(p[4:8]) != tc.requestKind || string(p[12:]) != wireTestSession {
				t.Fatal("invalid request frame")
			}
			if rest, err := io.ReadAll(c.r); err != nil || string(rest) != "NEXT" {
				t.Fatal("lost frame boundary")
			}
		})
	}
}

func TestTimeQueryWireSessionEvents(t *testing.T) {
	for _, request := range []uint32{1, 3, 4} {
		c := newWireReply(4)
		copy(c.reply[16:32], "fedcba9876543210")
		got, err := timeQueryRoundTrip(c, wireTestSession, request)
		if err != nil || got.kind != 4 || got.newSession != "fedcba9876543210" {
			t.Fatalf("session change failed for request %d: %v", request, err)
		}
		if _, err := timeQueryRoundTrip(newWireReply(3), wireTestSession, request); !errors.Is(err, ErrSessionTerminated) {
			t.Fatalf("server shutdown: %v", err)
		}
	}
	for _, kind := range []uint32{1, 2} {
		if _, err := timeQueryExchange(newWireReply(kind), wireTestSession, false); !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("zero remaining time: %v", err)
		}
	}
}

func TestTimeQueryWireInvalidReplies(t *testing.T) {
	for _, tc := range []struct {
		name    string
		kind    uint32
		prepare func(*timeQueryWireConn)
		want    error
	}{
		{"unknown kind", 99, nil, errInvalidTimeQueryReply},
		{"unexpected connect", 5, nil, errInvalidTimeQueryReply},
		{"unrelated shutdown", 3, func(c *timeQueryWireConn) { c.badTick = true }, errInvalidTimeQueryReply},
		{"wrong header", 3, func(c *timeQueryWireConn) { copy(c.reply, "HTTP") }, errInvalidTimeQueryReply},
		{"unchanged ID", 4, func(c *timeQueryWireConn) { copy(c.reply[16:], wireTestSession) }, errInvalidTimeQueryReply},
		{"invalid ID", 4, func(c *timeQueryWireConn) { copy(c.reply[16:], "private-\x00invalid") }, errInvalidTimeQueryReply},
		{"negative duration", 2, func(c *timeQueryWireConn) { c.reply[12] = 0xff }, errInvalidTimeQueryReply},
		{"short write", 3, func(c *timeQueryWireConn) { c.short = true }, io.ErrShortWrite},
		{"short header", 3, func(c *timeQueryWireConn) { c.reply = c.reply[:59] }, io.ErrUnexpectedEOF},
		{"short broadcast", 3, func(c *timeQueryWireConn) { c.reply[59] = 1 }, io.EOF},
		{"oversized broadcast", 3, func(c *timeQueryWireConn) { c.reply[56] = 1 }, errInvalidTimeQueryReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newWireReply(tc.kind)
			if tc.prepare != nil {
				tc.prepare(c)
			}
			_, err := timeQueryExchange(c, wireTestSession, false)
			if !errors.Is(err, tc.want) || strings.Contains(err.Error(), wireTestSession) || strings.Contains(err.Error(), "private") {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	if _, err := timeQueryHandshake(newWireReply(1), wireTestSession); !errors.Is(err, errInvalidTimeQueryReply) {
		t.Fatalf("unexpected status during handshake: %v", err)
	}
	for _, session := range []string{"", "short", "0123456789abcde;", "0123456789abcdefg"} {
		c := newWireReply(5)
		if _, err := timeQueryHandshake(c, session); err == nil || len(c.request) != 0 {
			t.Fatal("used invalid session")
		}
	}
}
