package easyconnect

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	diag "uneasyconnect/internal/diagnostic"
)

// The first eight bytes contain the result and virtual IP. The Windows
// client reads up to 36 bytes, including the LAN address for data heartbeats.
// The caller arms the connection for setup and clears its deadline afterward.
func readAllocation(ctx context.Context, conn net.Conn) ([36]byte, error) {
	var reply [36]byte
	if _, err := io.ReadFull(conn, reply[:1]); err != nil || reply[0] != 0 {
		return reply, err
	}
	if _, err := io.ReadFull(conn, reply[1:8]); err != nil {
		return reply, err
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	outer, limited := ctx.Deadline()
	fullWindow := !limited || deadline.Before(outer)
	if !fullWindow {
		deadline = outer
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return reply, err
	}
	n, err := io.ReadFull(conn, reply[8:])
	// Never treat EOF, a partial tail, or the overall setup timeout as a
	// legacy reply. A partial tail would also misalign the next command.
	var timeout net.Error
	if n == 0 && fullWindow && errors.As(err, &timeout) && timeout.Timeout() &&
		ctx.Err() == nil && !time.Now().Before(deadline) {
		diag.Printf(ctx, "easyconnect.control allocation bytes=8")
		return reply, nil
	}
	return reply, err
}
