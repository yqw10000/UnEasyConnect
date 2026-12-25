package easyconnect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestReadAllocationFragmented(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer conn.Close()
		defer peer.Close()
		want := [36]byte{4: 192, 6: 2, 7: 10, 12: 10, 15: 1, 35: 7}
		next := bytes.Repeat([]byte{15}, 36)
		go func() {
			peer.Write(want[:3])
			peer.Write(want[3:8])
			time.Sleep(200 * time.Millisecond)
			peer.Write(want[8:13])
			time.Sleep(200 * time.Millisecond)
			peer.Write(append(want[13:], next...))
		}()
		got, err := readAllocation(t.Context(), conn)
		if err != nil || got != want {
			t.Fatalf("allocation: %x %v", got, err)
		}
		var after [36]byte
		if _, err := io.ReadFull(conn, after[:]); err != nil || !bytes.Equal(after[:], next) {
			t.Fatalf("next command: %x %v", after, err)
		}
	})
}

func TestReadAllocationShortReplies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		n      int
		code   byte
		eof    bool
		budget time.Duration
		wait   time.Duration
		err    error
	}{
		{"rejected", 1, 8, false, time.Second, 0, nil},
		{"legacy", 8, 0, false, time.Second, 500 * time.Millisecond, nil},
		{"short IP", 7, 0, true, time.Second, time.Millisecond, io.ErrUnexpectedEOF},
		{"closed after IP", 8, 0, true, time.Second, time.Millisecond, io.EOF},
		{"truncated tail", 35, 0, true, time.Second, time.Millisecond, io.ErrUnexpectedEOF},
		{"partial tail stalled", 9, 0, false, time.Second, 500 * time.Millisecond, os.ErrDeadlineExceeded},
		{"short setup budget", 8, 0, false, 100 * time.Millisecond, 100 * time.Millisecond, os.ErrDeadlineExceeded},
		{"exact setup budget", 8, 0, false, 500 * time.Millisecond, 500 * time.Millisecond, os.ErrDeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, peer := net.Pipe()
				defer conn.Close()
				defer peer.Close()
				wire := [36]byte{tc.code, 4: 192, 6: 2, 7: 10, 8: 1}
				go func() {
					peer.Write(wire[:tc.n])
					if tc.eof {
						// Let the reader block in Read instead of racing SetReadDeadline.
						time.Sleep(time.Millisecond)
						peer.Close()
					}
				}()
				ctx, cancel := context.WithTimeout(t.Context(), tc.budget)
				defer cancel()
				start := time.Now()
				got, err := readAllocation(ctx, conn)
				var want [36]byte
				copy(want[:], wire[:tc.n])
				if !errors.Is(err, tc.err) || got != want || time.Since(start) != tc.wait {
					t.Fatalf("allocation after %v: %x %v", time.Since(start), got, err)
				}
			})
		})
	}
}
