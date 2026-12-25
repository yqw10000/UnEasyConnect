package atrust

import (
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm4"

	"uneasyconnect/internal/easyconnect"
)

const (
	spaSeedGUID       = "bd8e6db1-8a7f-4d0a-877e-ff824030a281"
	spaVersion        = 4
	spaTagTimestamp   = 1
	spaTagIV          = 2
	spaTagDigest      = 3
	spaTagExtData     = 4
	spaFieldDeviceID  = 0x0d
	spaFieldHostName  = 0x0e
	spaDataOffset     = 0xbc
	spaMaxSecretLen   = 260
	spaKnockInterval  = 60 * time.Second
	spaMaxFieldLen    = 0xffff
	spaTokenExtension = 0xff04
	spaTokenPeriod    = 28800
	spaTokenHeader    = "\x00\x24\x00\x01\x00\x20"
	spaTokenMagic     = "TSPA"

	// DTLS 1.2 ClientHello template offsets and length deltas for the trailing SPA extension.
	dtlsRecordLenOffset      = 0x0b
	dtlsHandshakeLenHiOffset = 0x0e
	dtlsHandshakeLenLoOffset = 0x10
	dtlsFragLenOffset        = 0x16
	dtlsRandomOffset         = 0x1b
	dtlsRandomLen            = 32
	dtlsExtTotalLenOffset    = 0x45
	dtlsSPAExtLenOffset      = 0xb6
	dtlsSPAMarkerOffset      = 0xb8
	dtlsRecordLenDelta       = 0xaf
	dtlsHandshakeLenDelta    = 0xa3
	dtlsExtTotalLenDelta     = 0x75
	dtlsSPAExtLenDelta       = 4
)

var dtlsSPAMarker = [4]byte{0x12, 0x34, 0x56, 0x78}

func spaHotpCode(key []byte, counter uint64) []byte {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := uint32(sum[off]&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	return []byte(fmt.Sprintf("%06d", code%1000000))
}

func buildSPAToken(secret string, now time.Time) ([]byte, error) {
	if err := ValidateSPASecret(secret); err != nil {
		return nil, err
	}
	code := spaHotpCode([]byte(secret), uint64(now.Unix()/spaTokenPeriod))
	digest := sha256.Sum256([]byte(secret + spaSeedGUID))
	token := make([]byte, 0, len(code)+len(spaTokenHeader)+len(digest)+len(spaTokenMagic))
	token = append(token, code...)
	token = append(token, spaTokenHeader...)
	token = append(token, digest[:]...)
	token = append(token, spaTokenMagic...)
	return token, nil
}

const spaHelloTemplateHex = "16fefd00000000000000000109010000fd00000000000000fdfefd6ab05a304ee4d0109a8f2cbcd843a547d2538b1c5d7f3ba6dc6d4e51d563bd6400000004c03000ff010000cf000b000403000102000a00340032000e000d0019000b000c00180009000a00160017000800060007001400150004000500120013000100020003000f0010001100230000000d0020001e060106020603050105020503040104020403030103020303020102020203000f0001010043005e01617070676174655f7370615f6b6579000000000000000000000000000000000000000000000000008424fbaf8d9c8d0afacab74f2398c3d8b7165817d5a780d7a5d24ba3e61e51e8f56edccc9f9d0f370bca5168abad26719fd206"

var spaHelloTemplate = func() []byte {
	b, err := hex.DecodeString(spaHelloTemplateHex)
	if err != nil || len(b) != 0x114 {
		panic("invalid aTrust SPA hello template")
	}
	return b
}()

func ValidSPASecret(s string) bool {
	if s == "" || len(s) > spaMaxSecretLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// ValidateSPASecret checks that s is a valid aTrust SPA secret.
func ValidateSPASecret(s string) error {
	if !ValidSPASecret(s) {
		return errors.New("aTrust SPA 安全码只能包含字母、数字和连字符")
	}
	return nil
}

func appendSPAField(dst []byte, tag byte, data []byte) []byte {
	dst = append(dst, tag)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(data)))
	return append(dst, data...)
}

func formatUUIDString(id [16]byte) string {
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	var out [36]byte
	hex.Encode(out[0:8], id[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], id[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], id[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], id[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], id[10:16])
	return string(out[:])
}

func sm4CBCEncrypt(key, iv, plain []byte) ([]byte, error) {
	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pad := block.BlockSize() - len(plain)%block.BlockSize()
	padded := make([]byte, len(plain)+pad)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(pad)
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out, nil
}

func buildSPAMessage(secret, deviceID, hostname string, now time.Time, r io.Reader) ([]byte, error) {
	if err := ValidateSPASecret(secret); err != nil {
		return nil, err
	}
	if len(deviceID) > spaMaxFieldLen || len(hostname) > spaMaxFieldLen {
		return nil, errors.New("aTrust SPA 扩展字段过长")
	}
	var id [16]byte
	if _, err := io.ReadFull(r, id[:]); err != nil {
		return nil, err
	}
	// The aTrust SPA protocol derives the 16-byte SM4-CBC IV from the ASCII prefix of a UUIDv4 string.
	uuid := formatUUIDString(id)
	iv := []byte(uuid[:16])

	digest := sha256.Sum256([]byte(secret + spaSeedGUID))
	keySum := md5.Sum([]byte(secret))
	key := keySum[:]

	var ext []byte
	ext = appendSPAField(ext, spaFieldDeviceID, []byte(deviceID))
	ext = appendSPAField(ext, spaFieldHostName, []byte(hostname))
	enc, err := sm4CBCEncrypt(key, iv, ext)
	if err != nil {
		return nil, err
	}

	var ts [10]byte
	tsText := strconv.FormatInt(now.Unix(), 10)
	if len(tsText) > len(ts) {
		return nil, errors.New("aTrust SPA 时间超出范围")
	}
	copy(ts[:], tsText)

	msg := make([]byte, 0, 1+3+10+3+len(iv)+3+len(digest)+3+len(enc)+32)
	msg = append(msg, spaVersion)
	msg = appendSPAField(msg, spaTagTimestamp, ts[:])
	msg = appendSPAField(msg, spaTagIV, iv)
	msg = appendSPAField(msg, spaTagDigest, digest[:])
	msg = appendSPAField(msg, spaTagExtData, enc)
	macInput := make([]byte, 0, len(msg)+len(key))
	macInput = append(macInput, msg...)
	macInput = append(macInput, key...)
	mac := sm3.Sum(macInput)
	msg = append(msg, mac[:]...)
	return msg, nil
}

func wrapSPAHello(msg []byte, r io.Reader) ([]byte, error) {
	packet := make([]byte, spaDataOffset+len(msg))
	copy(packet, spaHelloTemplate)
	if _, err := io.ReadFull(r, packet[dtlsRandomOffset:dtlsRandomOffset+dtlsRandomLen]); err != nil {
		return nil, err
	}
	copy(packet[spaDataOffset:], msg)

	n := len(msg)
	binary.BigEndian.PutUint16(packet[dtlsRecordLenOffset:], uint16(n+dtlsRecordLenDelta))

	handshake := n + dtlsHandshakeLenDelta
	packet[dtlsFragLenOffset] = byte(handshake >> 16)
	packet[dtlsFragLenOffset+1] = byte(handshake >> 8)
	packet[dtlsFragLenOffset+2] = byte(handshake)
	packet[dtlsHandshakeLenHiOffset] = packet[dtlsFragLenOffset]
	packet[dtlsHandshakeLenHiOffset+1] = packet[dtlsFragLenOffset+1]
	packet[dtlsHandshakeLenLoOffset] = packet[dtlsFragLenOffset+2]

	binary.BigEndian.PutUint16(packet[dtlsSPAExtLenOffset:], uint16(n+dtlsSPAExtLenDelta))
	binary.BigEndian.PutUint16(packet[dtlsExtTotalLenOffset:], uint16(n+dtlsExtTotalLenDelta))
	copy(packet[dtlsSPAMarkerOffset:], dtlsSPAMarker[:])
	return packet, nil
}

func buildSPAPacket(secret, deviceID, hostname string, now time.Time, r io.Reader) ([]byte, error) {
	msg, err := buildSPAMessage(secret, deviceID, hostname, now, r)
	if err != nil {
		return nil, err
	}
	return wrapSPAHello(msg, r)
}

// spaKnockingDialer wraps the aTrust underlay dialer (used only for the
// gateway and its advertised tunnel nodes) so a UDP SPA knock is sent to the
// gateway port at most once every spaKnockInterval before TCP dials.
type spaKnockingDialer struct {
	base     easyconnect.Dialer
	udp      easyconnect.Dialer
	host     string
	port     int
	secret   string
	deviceID string
	hostname string
	timeout  time.Duration

	mu         sync.Mutex
	last       time.Time
	now        func() time.Time
	rand       io.Reader
	wait       func(context.Context, time.Duration) error
	attempts   int
	retryDelay time.Duration
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func newSPAKnockingDialer(base easyconnect.Dialer, host string, port int, secret, deviceID string, timeout time.Duration) *spaKnockingDialer {
	hostname, _ := os.Hostname()
	udp := base
	if _, ok := base.(*net.Dialer); !ok {
		udp = &net.Dialer{Timeout: timeout}
	}
	return &spaKnockingDialer{
		base: base, udp: udp, host: host, port: port, secret: secret, deviceID: deviceID, hostname: hostname,
		timeout: timeout, now: time.Now, rand: rand.Reader, wait: sleepContext, attempts: 5, retryDelay: 300 * time.Millisecond,
	}
}

func isTCPNetwork(network string) bool {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return true
	}
	return false
}

func (d *spaKnockingDialer) knock(ctx context.Context) error {
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.last.IsZero() {
		if elapsed := now.Sub(d.last); elapsed >= 0 && elapsed < spaKnockInterval {
			return nil
		}
	}
	packet, err := buildSPAPacket(d.secret, d.deviceID, d.hostname, now, d.rand)
	if err != nil {
		return err
	}
	sendCtx := ctx
	if d.timeout > 0 {
		var cancel context.CancelFunc
		sendCtx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}
	conn, err := d.udp.DialContext(sendCtx, "udp", net.JoinHostPort(d.host, strconv.Itoa(d.port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := sendCtx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
	}
	if _, err := conn.Write(packet); err != nil {
		return err
	}
	d.last = now
	return nil
}

func (d *spaKnockingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !isTCPNetwork(network) {
		return d.base.DialContext(ctx, network, addr)
	}
	if err := d.knock(ctx); err != nil {
		return nil, fmt.Errorf("aTrust SPA 敲门失败: %w", err)
	}
	attempts := max(d.attempts, 1)
	var err error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			if werr := d.wait(ctx, d.retryDelay); werr != nil {
				break
			}
		}
		var conn net.Conn
		if conn, err = d.base.DialContext(ctx, network, addr); err == nil {
			return conn, nil
		}
	}
	return nil, err
}
