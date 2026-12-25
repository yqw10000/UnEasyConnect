package atrust

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm4"
	utls "github.com/refraction-networking/utls"

	"uneasyconnect/internal/easyconnect"
)

type spaRecordingConn struct {
	mu   sync.Mutex
	data []byte
}

func (c *spaRecordingConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *spaRecordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = append(c.data, p...)
	return len(p), nil
}
func (c *spaRecordingConn) packet() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.data...)
}
func (c *spaRecordingConn) Close() error                     { return nil }
func (c *spaRecordingConn) LocalAddr() net.Addr              { return nil }
func (c *spaRecordingConn) RemoteAddr() net.Addr             { return nil }
func (c *spaRecordingConn) SetDeadline(time.Time) error      { return nil }
func (c *spaRecordingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *spaRecordingConn) SetWriteDeadline(time.Time) error { return nil }

type spaDialerFunc func(context.Context, string, string) (net.Conn, error)

func (f spaDialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

func TestValidSPASecret(t *testing.T) {
	for _, ok := range []string{"frBtest1234Xh1", "a-b-C09", "a"} {
		if !ValidSPASecret(ok) {
			t.Errorf("ValidSPASecret(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a_b", "中文", "a.b", strings.Repeat("a", spaMaxSecretLen+1)} {
		if ValidSPASecret(bad) {
			t.Errorf("ValidSPASecret(%q) = true", bad)
		}
	}
}

func TestBuildSPAPacket(t *testing.T) {
	const (
		secret   = "frBtest1234Xh1"
		deviceID = "00112233445566778899aabbccddeeff"
		hostname = "test-host"
	)
	now := time.Unix(1798107948, 0)
	random := append([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, bytes.Repeat([]byte{0x5a}, 64)...)
	packet, err := buildSPAPacket(secret, deviceID, hostname, now, bytes.NewReader(random))
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) <= spaDataOffset || packet[spaDataOffset] != spaVersion {
		t.Fatalf("unexpected SPA header: len=%d", len(packet))
	}
	if got := string(packet[0x1b:0x3b]); got != strings.Repeat("\x5a", 32) {
		t.Fatalf("unexpected template random: %x", got)
	}
	if !bytes.Equal(packet[0x47:0xb6], spaHelloTemplate[0x47:0xb6]) || !bytes.Equal(packet[0x3b:0x45], spaHelloTemplate[0x3b:0x45]) {
		t.Fatal("template body changed")
	}

	msgLen := len(packet) - spaDataOffset
	if record := int(packet[0x0b])<<8 | int(packet[0x0c]); record != msgLen+0xaf {
		t.Fatalf("record length = %d, want %d", record, msgLen+0xaf)
	}
	if handshake := int(packet[0x16])<<16 | int(packet[0x17])<<8 | int(packet[0x18]); handshake != msgLen+0xa3 {
		t.Fatalf("handshake length = %d, want %d", handshake, msgLen+0xa3)
	}
	if int(packet[0x10]) != (msgLen+0xa3)&0xff || packet[0x0e] != packet[0x16] || packet[0x0f] != packet[0x17] {
		t.Fatal("unexpected handshake length mirror")
	}
	if got := int(packet[0xb6])<<8 | int(packet[0xb7]); got != msgLen+4 {
		t.Fatalf("tail length = %d, want %d", got, msgLen+4)
	}
	if got := int(packet[0x45])<<8 | int(packet[0x46]); got != msgLen+0x75 {
		t.Fatalf("extension length = %d, want %d", got, msgLen+0x75)
	}
	if !bytes.Equal(packet[0xb8:0xbc], []byte{0x12, 0x34, 0x56, 0x78}) {
		t.Fatalf("unexpected trailer marker %x", packet[0xb8:0xbc])
	}

	pos := spaDataOffset + 1
	next := func() (byte, []byte) {
		t.Helper()
		if pos+3 > len(packet) {
			t.Fatal("truncated SPA packet")
		}
		tag := packet[pos]
		n := int(packet[pos+1])<<8 | int(packet[pos+2])
		if pos+3+n > len(packet) {
			t.Fatal("truncated SPA field")
		}
		value := packet[pos+3 : pos+3+n]
		pos += 3 + n
		return tag, value
	}

	uuid := formatUUIDString([16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	if uuid != "00010203-0405-4607-8809-0a0b0c0d0e0f" {
		t.Fatalf("unexpected UUID %q", uuid)
	}
	iv := []byte(uuid[:16])
	digest := sha256.Sum256([]byte(secret + spaSeedGUID))
	key := md5.Sum([]byte(secret))

	tag, value := next()
	if tag != 1 || string(value) != "1798107948" {
		t.Fatalf("timestamp field tag=%d value=%q", tag, value)
	}
	tag, value = next()
	if tag != 2 || !bytes.Equal(value, iv) {
		t.Fatalf("nonce field tag=%d value=%x", tag, value)
	}
	tag, value = next()
	if tag != 3 || !bytes.Equal(value, digest[:]) {
		t.Fatalf("digest field tag=%d value=%x", tag, value)
	}
	tag, enc := next()
	if tag != 4 || len(enc) == 0 || len(enc)%sm4.BlockSize != 0 {
		t.Fatalf("extdata field tag=%d len=%d", tag, len(enc))
	}
	block, err := sm4.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, len(enc))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, enc)
	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > sm4.BlockSize || pad > len(plain) {
		t.Fatalf("invalid padding %d", pad)
	}
	for _, b := range plain[len(plain)-pad:] {
		if int(b) != pad {
			t.Fatal("invalid padding bytes")
		}
	}
	plain = plain[:len(plain)-pad]
	wantExt := appendSPAField(appendSPAField(nil, spaFieldDeviceID, []byte(deviceID)), spaFieldHostName, []byte(hostname))
	if !bytes.Equal(plain, wantExt) {
		t.Fatalf("extdata = %x, want %x", plain, wantExt)
	}

	if pos+32 != len(packet) {
		t.Fatalf("unexpected trailing size: pos=%d len=%d", pos, len(packet))
	}
	macInput := append(append([]byte(nil), packet[spaDataOffset:pos]...), key[:]...)
	mac := sm3.Sum(macInput)
	if !bytes.Equal(packet[pos:], mac[:]) {
		t.Fatalf("trailing mac = %x, want %x", packet[pos:], mac)
	}
}

func TestSPAKnockingDialerRateLimit(t *testing.T) {
	now := time.Unix(1798107948, 0)
	var baseDials, udpDials atomic.Int32
	var lastAddr string
	var lastUDP *spaRecordingConn
	var udpMu sync.Mutex
	base := spaDialerFunc(func(context.Context, string, string) (net.Conn, error) {
		baseDials.Add(1)
		return &spaRecordingConn{}, nil
	})
	udp := spaDialerFunc(func(_ context.Context, network, addr string) (net.Conn, error) {
		if network != "udp" {
			t.Errorf("unexpected UDP network %q", network)
		}
		udpDials.Add(1)
		conn := &spaRecordingConn{}
		udpMu.Lock()
		lastAddr = addr
		lastUDP = conn
		udpMu.Unlock()
		return conn, nil
	})
	d := newSPAKnockingDialer(base, "198.51.100.10", 10443, "frBtest1234Xh1", "device", time.Second)
	d.udp = udp
	d.now = func() time.Time { return now }
	d.rand = bytes.NewReader(make([]byte, 4096))
	d.wait = func(context.Context, time.Duration) error { return nil }

	ctx := context.Background()
	if _, err := d.DialContext(ctx, "tcp", "198.51.100.10:10443"); err != nil {
		t.Fatal(err)
	}
	if udpDials.Load() != 1 || baseDials.Load() != 1 {
		t.Fatalf("after first dial udp=%d base=%d", udpDials.Load(), baseDials.Load())
	}
	udpMu.Lock()
	if lastAddr != "198.51.100.10:10443" {
		t.Fatalf("SPA destination = %q", lastAddr)
	}
	conn := lastUDP
	udpMu.Unlock()
	pkt := conn.packet()
	if len(pkt) <= spaDataOffset || pkt[spaDataOffset] != spaVersion {
		t.Fatalf("unexpected UDP SPA payload len=%d", len(pkt))
	}

	now = now.Add(30 * time.Second)
	if _, err := d.DialContext(ctx, "tcp", "198.51.100.10:10443"); err != nil {
		t.Fatal(err)
	}
	if udpDials.Load() != 1 || baseDials.Load() != 2 {
		t.Fatalf("rate limit failed udp=%d base=%d", udpDials.Load(), baseDials.Load())
	}

	now = now.Add(31 * time.Second)
	if _, err := d.DialContext(ctx, "tcp", "198.51.100.10:10443"); err != nil {
		t.Fatal(err)
	}
	if udpDials.Load() != 2 {
		t.Fatalf("expected renewed knock, udp=%d", udpDials.Load())
	}
}

func TestSPAKnockingDialerRetriesAfterKnock(t *testing.T) {
	var baseCalls, udpCalls atomic.Int32
	base := spaDialerFunc(func(context.Context, string, string) (net.Conn, error) {
		if baseCalls.Add(1) < 3 {
			return nil, errors.New("connection refused")
		}
		return &spaRecordingConn{}, nil
	})
	udp := spaDialerFunc(func(context.Context, string, string) (net.Conn, error) {
		udpCalls.Add(1)
		return &spaRecordingConn{}, nil
	})
	d := newSPAKnockingDialer(base, "198.51.100.10", 10443, "frBtest1234Xh1", "device", time.Second)
	d.udp = udp
	d.rand = bytes.NewReader(make([]byte, 4096))
	d.wait = func(context.Context, time.Duration) error { return nil }

	if _, err := d.DialContext(context.Background(), "tcp", "198.51.100.10:10443"); err != nil {
		t.Fatal(err)
	}
	if baseCalls.Load() != 3 || udpCalls.Load() != 1 {
		t.Fatalf("base=%d udp=%d", baseCalls.Load(), udpCalls.Load())
	}
}

func TestSPAKnockingDialerUDPError(t *testing.T) {
	var baseCalls atomic.Int32
	base := spaDialerFunc(func(context.Context, string, string) (net.Conn, error) {
		baseCalls.Add(1)
		return &spaRecordingConn{}, nil
	})
	udp := spaDialerFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("udp unavailable")
	})
	d := newSPAKnockingDialer(base, "198.51.100.10", 10443, "frBtest1234Xh1", "device", time.Second)
	d.udp = udp
	d.rand = bytes.NewReader(make([]byte, 4096))
	if _, err := d.DialContext(context.Background(), "tcp", "198.51.100.10:10443"); err == nil || !strings.Contains(err.Error(), "aTrust SPA 敲门失败") {
		t.Fatalf("unexpected error: %v", err)
	}
	if baseCalls.Load() != 0 {
		t.Fatalf("TCP dial should not run after SPA failure, got %d", baseCalls.Load())
	}
}

func TestBuildSPAToken(t *testing.T) {
	cases := []struct {
		unix int64
		want string
	}{
		{1798107948, "3430333831350024000100204ae49aff84dbe4afb55bac15c2c6aea862ea450c653ca5dd6398a440ee5d3f6954535041"},
		{1798139520, "3032363934330024000100204ae49aff84dbe4afb55bac15c2c6aea862ea450c653ca5dd6398a440ee5d3f6954535041"},
	}
	for _, tc := range cases {
		got, err := buildSPAToken("frBtest1234Xh1", time.Unix(tc.unix, 0))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != tc.want {
			t.Fatalf("token at %d = %x, want %s", tc.unix, got, tc.want)
		}
	}
	if _, err := buildSPAToken("bad secret", time.Now()); err == nil {
		t.Fatal("invalid secret accepted")
	}
}

func TestSPATLSHandshakeLocal(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	host := u.Hostname()
	hs := newSPATLSHandshake(host, port, "frBtest1234Xh1", 5*time.Second)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := hs(context.Background(), "tcp", addr, (&net.Dialer{}).DialContext, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", addr); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "200") {
		t.Fatalf("unexpected response line %q", line)
	}
}

func TestSPANodeTLSHandshakeLocal(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host := u.Hostname()
	addr := u.Host
	hs := newSPANodeTLSHandshake("frBtest1234Xh1", 5*time.Second)
	conn, err := hs(context.Background(), "tcp", addr, (&net.Dialer{}).DialContext, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", addr); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "200") {
		t.Fatalf("unexpected response line %q", line)
	}
}

func TestNewWithSPASecret(t *testing.T) {
	base := &net.Dialer{}
	opts := easyconnect.Options{Server: "https://198.51.100.10:10443", Dialer: base, Timeout: time.Second, Insecure: true, ATrustSPASecret: "frBtest1234Xh1"}
	c, err := New(opts, "", "00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	d, ok := c.d.Dialer.(*spaKnockingDialer)
	if !ok || d.secret != "frBtest1234Xh1" || d.deviceID != "00112233445566778899aabbccddeeff" || d.host != "198.51.100.10" || d.port != 10443 {
		t.Fatalf("unexpected dialer: %#v", c.d.Dialer)
	}
	if c.tlsHandshake == nil {
		t.Fatal("SPA TLS handshake not configured")
	}
	c.Close()

	opts.ATrustSPASecret = "bad secret"
	if _, err := New(opts, "", "00112233445566778899aabbccddeeff"); err == nil {
		t.Fatal("expected invalid SPA secret error")
	}

	opts.ATrustSPASecret = ""
	c, err = New(opts, "", "00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	if c.d.Dialer != base {
		t.Fatalf("dialer should be unchanged without SPA secret: %#v", c.d.Dialer)
	}
	if c.tlsHandshake != nil {
		t.Fatal("SPA TLS handshake should not be configured without SPA secret")
	}
	c.Close()
}

func TestSameHost(t *testing.T) {
	if !sameHost("vpn.example.com", "VPN.EXAMPLE.COM.") || sameHost("vpn.example.com", "other.example.com") {
		t.Fatal("domain matching failed")
	}
	if !sameHost("198.51.100.10", "::ffff:198.51.100.10") || sameHost("198.51.100.10", "198.51.100.11") {
		t.Fatal("IP matching failed")
	}
}

func TestSPATLSHandshakeVerificationErrorType(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	hs := newSPANodeTLSHandshake("frBtest1234Xh1", 5*time.Second)
	_, err = hs(context.Background(), "tcp", u.Host, (&net.Dialer{}).DialContext, &tls.Config{ServerName: u.Hostname()})
	var stdErr *tls.CertificateVerificationError
	if !errors.As(err, &stdErr) || len(stdErr.UnverifiedCertificates) == 0 {
		t.Fatalf("expected *tls.CertificateVerificationError with unverified certs, got %T: %v", err, err)
	}
}

func TestInsertSPAExtensionOrder(t *testing.T) {
	spa := &utls.GenericExtension{Id: spaTokenExtension, Data: []byte("tok")}
	exts := []utls.TLSExtension{
		&utls.SNIExtension{},
		&utls.UtlsPaddingExtension{},
		&utls.FakePreSharedKeyExtension{},
	}
	got := insertSPAExtension(exts, spa)
	if len(got) != 4 || got[1] != spa {
		t.Fatalf("expected SPA extension before padding/PSK, got order %#v", got)
	}
	pskOnly := []utls.TLSExtension{
		&utls.SNIExtension{},
		&utls.FakePreSharedKeyExtension{},
	}
	got = insertSPAExtension(pskOnly, spa)
	if len(got) != 3 || got[1] != spa {
		t.Fatalf("expected SPA extension before PSK, got order %#v", got)
	}
}
