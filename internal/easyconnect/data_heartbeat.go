package easyconnect

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	diag "uneasyconnect/internal/diagnostic"
)

// The Windows TCP data channel uses a fixed ICMP echo to the LAN address
// supplied in the IP allocation reply. No session credentials go in the echo.
const (
	dataHeartbeatInterval = 30 * time.Second
	dataHeartbeatPayload  = "SANGFORSCSIPCLIENTABCDEFGHIJKLMNOPQRSTUVWXYZABCD"
	dataHeartbeatSize     = 20 + 8 + len(dataHeartbeatPayload)
)

func (t *Tunnel) dataHeartbeatPacket() []byte {
	if !ValidHostIP(t.IP) || !ValidHostIP(t.heartbeatIP) || t.heartbeatIP == t.IP {
		return nil
	}
	src, dst := t.IP.As4(), t.heartbeatIP.As4()
	if src[0] == 0 || src[0] >= 224 || dst[0] == 0 || dst[0] >= 224 {
		return nil
	}
	p := make([]byte, dataHeartbeatSize)
	p[0], p[8], p[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	// The client stores these three constants in little-endian order.
	binary.LittleEndian.PutUint16(p[4:6], 0xaabb)
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	checksum.Put(p[10:12], ^checksum.Checksum(p[:20], 0))
	p[20] = 8
	binary.LittleEndian.PutUint16(p[24:26], 0x1122)
	binary.LittleEndian.PutUint16(p[26:28], 0x3344)
	copy(p[28:], dataHeartbeatPayload)
	checksum.Put(p[22:24], ^checksum.Checksum(p[20:], 0))
	return p
}

func (t *Tunnel) isDataHeartbeatReply(p []byte) bool {
	if len(p) != dataHeartbeatSize || p[0] != 0x45 || p[9] != 1 ||
		int(binary.BigEndian.Uint16(p[2:4])) != dataHeartbeatSize ||
		binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 || p[20] != 0 || p[21] != 0 {
		return false
	}
	// Some gateways swap the echo identifier. Require the exact endpoints,
	// sequence and payload so an application's ping still reaches its caller.
	id := binary.LittleEndian.Uint16(p[24:26])
	return (id == 0x1122 || id == 0x2211) &&
		binary.LittleEndian.Uint16(p[26:28]) == 0x3344 &&
		netip.AddrFrom4([4]byte(p[12:16])) == t.heartbeatIP &&
		netip.AddrFrom4([4]byte(p[16:20])) == t.IP &&
		string(p[28:]) == dataHeartbeatPayload
}

func (t *Tunnel) runDataHeartbeat(ctx context.Context) error {
	packet := t.dataHeartbeatPacket()
	if packet == nil {
		diag.Printf(ctx, "easyconnect.data heartbeat result=skipped reason=invalid_endpoint")
		return nil
	}
	timer := time.NewTimer(dataHeartbeatInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		// Check idle time under the same lock as ordinary writes and channel
		// recovery. Only this fixed packet is independent of application ACLs.
		t.txMu.Lock()
		if ctx.Err() != nil {
			t.txMu.Unlock()
			return nil
		}
		if next := dataHeartbeatInterval - time.Since(t.lastTx); next > 0 {
			t.txMu.Unlock()
			timer.Reset(next)
			continue
		}
		sent, err := t.writeIPv4Locked(packet)
		t.txMu.Unlock()
		if ctx.Err() != nil {
			return nil
		}
		result := diag.Result(err)
		if err == nil && !sent {
			result = "channel_recovered"
		}
		diag.Printf(ctx, "easyconnect.data heartbeat result=%s", result)
		if err != nil {
			return fmt.Errorf("L3 data heartbeat: %w", err)
		}
		timer.Reset(dataHeartbeatInterval)
	}
}
