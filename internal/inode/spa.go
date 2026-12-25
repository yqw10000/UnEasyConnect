package inode

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func sendKnock(ctx context.Context, dialer easyconnect.Dialer, host string, udpPort, targetPort int, aid, key string) error {
	conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(host, strconv.Itoa(udpPort)))
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
	}
	_, err = conn.Write(buildKnockPacket(aid, key, targetPort, time.Now()))
	return err
}

func luhnDigit(s string) byte {
	sum := 0
	double := true
	for i := len(s) - 1; i >= 0; i-- {
		c := s[i]
		if c < '0' || c > '9' {
			continue
		}
		d := int(c - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return byte((10 - sum%10) % 10)
}

func msvcRand(seed uint32) uint32 {
	state := seed*214013 + 2531011
	return (state >> 16) & 0x7fff
}

func spaHotp(key []byte, rnd uint32) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(rnd))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	// iNode 使用摘要中固定位置的四个字节。
	const offset = 8
	v := uint32(sum[offset]&0x7f)<<24 | uint32(sum[offset+1])<<16 | uint32(sum[offset+2])<<8 | uint32(sum[offset+3])
	five := fmt.Sprintf("%05d", v%100000)
	return five + string('0'+luhnDigit(five))
}

// buildKnockPacket 构造 47 字节敲门报文，末尾携带需要放行的 TCP 端口。
func buildKnockPacket(clientAid, clientKey string, gatewayPort int, now time.Time) []byte {
	randValue := msvcRand(uint32(now.Unix()))
	aid := []byte(clientAid)
	if len(aid) > 32 {
		aid = aid[:32]
	}
	code := spaHotp([]byte(clientKey), randValue)
	pkt := make([]byte, 0, 47)
	pkt = append(pkt, 0x10, 0x01)
	pkt = append(pkt, aid...)
	pkt = append(pkt, make([]byte, 32-len(aid))...)
	var r [4]byte
	binary.BigEndian.PutUint32(r[:], randValue)
	pkt = append(pkt, r[:]...)
	pkt = append(pkt, code...)
	pkt = append(pkt, 1)
	pkt = append(pkt, byte(gatewayPort>>8), byte(gatewayPort))
	return pkt
}
