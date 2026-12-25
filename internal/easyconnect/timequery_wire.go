package easyconnect

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"time"
)

// Windows EasyConnect 7.6.7 uses separate request (TIMQ) and reply (ACKQ)
// codes. A connect request expects ACKQ 5, a periodic query expects 1 or 2,
// and either can receive a shutdown (3) or a session change (4).
const (
	timeQueryActive  = 1
	timeQueryIdle    = 3
	timeQueryConnect = 4

	timeQueryMaxBroadcast = 1 << 20 // Local limit on discarded announcement data.
)

var (
	timeQueryEpoch           = time.Now()
	errInvalidTimeQueryReply = errors.New("invalid EasyConnect time query reply")
)

type timeQueryReply struct {
	kind       uint32
	remaining  uint32 // Seconds, only for an ordinary status reply.
	newSession string
	fluxUp     uint64
	fluxDown   uint64
}

// The caller owns the TIMQ TLS connection and its deadlines.
func timeQueryHandshake(conn net.Conn, session string) (timeQueryReply, error) {
	return timeQueryRoundTrip(conn, session, timeQueryConnect)
}

func timeQueryExchange(conn net.Conn, session string, active bool) (timeQueryReply, error) {
	if active {
		return timeQueryRoundTrip(conn, session, timeQueryActive)
	}
	return timeQueryRoundTrip(conn, session, timeQueryIdle)
}

func timeQueryRoundTrip(conn io.ReadWriter, session string, request uint32) (timeQueryReply, error) {
	if len(session) != l3SessionSize || !validSession(session) {
		return timeQueryReply{}, errors.New("invalid EasyConnect time query session")
	}
	// The Windows client sends a millisecond tick. Only the low 32 bits
	// travel on the wire and the gateway echoes them back unchanged.
	tick := uint32(time.Since(timeQueryEpoch).Milliseconds())
	var req [28]byte
	copy(req[:4], "TIMQ")
	binary.BigEndian.PutUint32(req[4:8], request)
	binary.BigEndian.PutUint32(req[8:12], tick)
	copy(req[12:], session)
	if n, err := conn.Write(req[:]); err != nil {
		return timeQueryReply{}, err
	} else if n != len(req) {
		return timeQueryReply{}, io.ErrShortWrite
	}

	var hdr [60]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return timeQueryReply{}, err
	}
	if string(hdr[:4]) != "ACKQ" || binary.BigEndian.Uint32(hdr[8:12]) != tick {
		return timeQueryReply{}, errInvalidTimeQueryReply
	}
	// The optional gateway announcement belongs to this frame. Discard it
	// without logging its content or allocating a peer-sized buffer.
	size := binary.BigEndian.Uint32(hdr[56:60])
	if size > timeQueryMaxBroadcast {
		return timeQueryReply{}, errInvalidTimeQueryReply
	}
	if size > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(size)); err != nil {
			return timeQueryReply{}, err
		}
	}

	reply := timeQueryReply{kind: binary.BigEndian.Uint32(hdr[4:8])}
	switch reply.kind {
	case 1, 2:
		if request == timeQueryConnect {
			return timeQueryReply{}, errInvalidTimeQueryReply
		}
		reply.remaining = binary.BigEndian.Uint32(hdr[12:16])
		if reply.remaining > math.MaxInt32 {
			return timeQueryReply{}, errInvalidTimeQueryReply
		}
		if reply.remaining == 0 {
			return reply, ErrSessionExpired
		}
		reply.fluxUp = binary.BigEndian.Uint64(hdr[40:48])
		reply.fluxDown = binary.BigEndian.Uint64(hdr[48:56])
	case 3:
		return reply, ErrSessionTerminated
	case 4:
		reply.newSession = string(hdr[16:32])
		if reply.newSession == session || !validSession(reply.newSession) {
			return timeQueryReply{}, errInvalidTimeQueryReply
		}
	case 5:
		if request != timeQueryConnect {
			return timeQueryReply{}, errInvalidTimeQueryReply
		}
	default:
		return timeQueryReply{}, errInvalidTimeQueryReply
	}
	return reply, nil
}
