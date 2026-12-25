package easyconnect

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	diag "uneasyconnect/internal/diagnostic"
)

func heartbeatTestTunnel() *Tunnel {
	return &Tunnel{IP: netip.MustParseAddr("192.0.2.2"), heartbeatIP: netip.MustParseAddr("10.0.0.1")}
}

func TestDataHeartbeatPacket(t *testing.T) {
	tunnel := heartbeatTestTunnel()
	// Windows TCP wire format including IPv4 and ICMP checksums.
	want, err := hex.DecodeString("4500004cbbaa00004001f303c00002020a00000108007e8622114433")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, "SANGFORSCSIPCLIENTABCDEFGHIJKLMNOPQRSTUVWXYZABCD"...)
	if got := tunnel.dataHeartbeatPacket(); !bytes.Equal(got, want) {
		t.Fatalf("unexpected heartbeat: %x", got)
	}
	for _, ip := range []string{"0.0.0.0", "0.1.2.3", "127.0.0.1", "169.254.1.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "192.0.2.2", "::1"} {
		tunnel.heartbeatIP = netip.MustParseAddr(ip)
		if tunnel.dataHeartbeatPacket() != nil {
			t.Errorf("unexpected heartbeat to %s", ip)
		}
	}
}

func TestDataHeartbeatReplies(t *testing.T) {
	tunnel := heartbeatTestTunnel()
	reply := tunnel.dataHeartbeatPacket()
	copy(reply[12:16], tunnel.heartbeatIP.AsSlice())
	copy(reply[16:20], tunnel.IP.AsSlice())
	reply[20], reply[22] = 0, 0x86
	if !tunnel.isDataHeartbeatReply(reply) {
		t.Fatal("missing echo reply")
	}
	for _, i := range []int{0, 3, 6, 9, 12, 16, 20, 21, 24, 26, 28, 75} {
		other := bytes.Clone(reply)
		other[i] ^= 1
		if tunnel.isDataHeartbeatReply(other) {
			t.Errorf("unrelated packet matched after changing byte %d", i)
		}
	}
	// Repeated replies must not exhaust the channel recovery budget or
	// consume the next application's ping response in the same TLS stream.
	swapped := bytes.Clone(reply)
	swapped[24], swapped[25] = swapped[25], swapped[24]
	swapped[22], swapped[23] = 0x97, 0x75
	app := bytes.Clone(reply)
	app[28]++
	app[22]--
	rx, peer := net.Pipe()
	tunnel.rx = rx
	defer tunnel.Close()
	go func() {
		defer peer.Close()
		peer.Write(bytes.Join([][]byte{reply, swapped, reply, app}, nil))
	}()
	if got, err := tunnel.ReadPacket(); err != nil || !bytes.Equal(got, app) {
		t.Fatalf("application packet: %x %v", got, err)
	}
}

func TestDataHeartbeatAfterIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tunnel := heartbeatTestTunnel()
		tx, peer := net.Pipe()
		tunnel.tx = tx
		defer peer.Close()
		defer tunnel.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- tunnel.runDataHeartbeat(ctx) }()

		time.Sleep(10 * time.Second)
		app := make([]byte, 20)
		app[0], app[3] = 0x45, 20
		written := make(chan error, 1)
		go func() { written <- tunnel.WritePacket(app) }()
		if got, err := readIPv4(peer); err != nil || !bytes.Equal(got, app) {
			t.Fatalf("ordinary packet: %x %v", got, err)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
		if tunnel.lastTx.IsZero() {
			t.Fatal("ordinary packet did not signal application traffic")
		}
		last := time.Now()
		for i := 1; i <= 2; i++ {
			got, err := readIPv4(peer)
			if err != nil || !bytes.Equal(got, tunnel.dataHeartbeatPacket()) || time.Since(last) != time.Duration(i)*30*time.Second {
				t.Fatalf("heartbeat %d after %v: %x %v", i, time.Since(last), got, err)
			}
		}
		cancel()
		if err := <-done; err != nil || !tunnel.lastTx.Equal(last) {
			t.Fatalf("heartbeat counted as application traffic or failed to stop: %v", err)
		}
	})
}

func TestDataHeartbeatChannelRejected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tunnel := heartbeatTestTunnel()
		tx, peer := net.Pipe()
		peer.Close()
		tunnel.tx = tx
		tunnel.ctx, tunnel.cancel = context.WithCancel(t.Context())
		defer tunnel.Close()
		rejected := &ChannelRejectedError{Code: 8}
		tunnel.reopen = func(_ context.Context, command byte) (net.Conn, error) {
			if command != 5 {
				t.Fatalf("reopened channel %d", command)
			}
			return nil, rejected
		}
		if err := tunnel.runDataHeartbeat(tunnel.ctx); !errors.Is(err, rejected) {
			t.Fatalf("lost channel rejection: %v", err)
		}
	})
}

func TestDataHeartbeatCloseDuringWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tunnel := heartbeatTestTunnel()
		tx, peer := net.Pipe()
		defer peer.Close()
		tunnel.tx = tx
		tunnel.ctx, tunnel.cancel = context.WithCancel(t.Context())
		defer tunnel.Close()
		done := make(chan error, 1)
		tunnel.workers.Go(func() { done <- tunnel.runDataHeartbeat(tunnel.ctx) })

		// Leave most of the heartbeat blocked in Write. Application packets
		// cannot interleave, and closing the tunnel must unblock the worker.
		var first [1]byte
		if _, err := peer.Read(first[:]); err != nil {
			t.Fatal(err)
		}
		if tunnel.txMu.TryLock() {
			tunnel.txMu.Unlock()
			t.Fatal("heartbeat was written outside the packet write lock")
		}
		tunnel.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestDataHeartbeatChannelRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tunnel := heartbeatTestTunnel()
		tx, peer := net.Pipe()
		peer.Close()
		tunnel.tx = tx
		var logs strings.Builder
		ctx := diag.Start(diag.WithSink(t.Context(), func(line string) { logs.WriteString(line) }), "easyconnect")
		tunnel.ctx, tunnel.cancel = context.WithCancel(ctx)
		defer tunnel.Close()
		replacement, remote := net.Pipe()
		defer remote.Close()
		tunnel.reopen = func(context.Context, byte) (net.Conn, error) {
			return replacement, nil
		}
		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- tunnel.runDataHeartbeat(tunnel.ctx) }()
		got, err := readIPv4(remote)
		if err != nil || !bytes.Equal(got, tunnel.dataHeartbeatPacket()) || time.Since(start) < 60*time.Second {
			t.Fatalf("unexpected heartbeat after recovery at %v: %v", time.Since(start), err)
		}
		synctest.Wait()
		tunnel.cancel()
		if err := <-done; err != nil || !tunnel.lastTx.IsZero() {
			t.Fatalf("unexpected session state after heartbeat: %v", err)
		}
		if !strings.Contains(logs.String(), "heartbeat result=channel_recovered") ||
			strings.Count(logs.String(), "heartbeat result=ok") != 1 ||
			strings.Contains(logs.String(), tunnel.IP.String()) || strings.Contains(logs.String(), tunnel.heartbeatIP.String()) {
			t.Fatalf("unexpected diagnostics: %s", logs.String())
		}
	})
}
