package inode

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func TestBuildKnockPacket(t *testing.T) {
	now := time.Unix(1798166276, 0)
	aid := "aabbccddeeff00112233445566778899"
	key := "0123456789abcdef0123456789abcdef"
	pkt := buildKnockPacket(aid, key, 10443, now)
	if len(pkt) != 47 {
		t.Fatalf("packet length %d", len(pkt))
	}
	if pkt[0] != 0x10 || pkt[1] != 0x01 {
		t.Fatalf("bad prefix %x", pkt[:2])
	}
	if string(pkt[2:34]) != aid {
		t.Fatalf("bad aid")
	}
	rnd := binary.BigEndian.Uint32(pkt[34:38])
	if rnd != 28870 {
		t.Fatalf("bad nonce %d", rnd)
	}
	code := string(pkt[38:44])
	if code != "005207" {
		t.Fatalf("bad code %q", code)
	}
	if pkt[44] != 1 || binary.BigEndian.Uint16(pkt[45:47]) != 10443 {
		t.Fatalf("bad port header %x", pkt[44:47])
	}
}

func ipv4Packet() []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 28)
	pkt[8] = 64
	pkt[9] = 1
	copy(pkt[12:16], []byte{192, 0, 2, 55})
	copy(pkt[16:20], []byte{192, 0, 2, 1})
	return pkt
}

func TestTunnelReadFrames(t *testing.T) {
	payload := ipv4Packet()
	var stream bytes.Buffer
	stream.Write([]byte{0x02, 0x01, 0x00, 0x00})
	stream.Write([]byte{0x02, 0x02, 0, 2, 0xaa, 0xbb})
	stream.Write([]byte{0x03, 0x01, 0x00, 0x02, 0xaa, 0xbb})
	stream.Write([]byte{0x01, 0x00, byte(len(payload) >> 8), byte(len(payload))})
	stream.Write(payload)
	pc := &tunnelConn{reader: bufio.NewReader(&stream)}
	buf := make([]byte, 2048)
	n, err := pc.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(payload) || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("unexpected payload %d", n)
	}
}

func TestReadHeaders(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.55\r\nSUBNETMASK: 24\r\nROUTES: 192.168.100.0/24;192.168.210.6/32\r\nEXCLUDE ROUTES: 10.0.0.0/8\r\nGATEWAY: 192.168.200.1\r\nKEEPALIVETIME: 30\r\n\r\n"
	status, h, err := readHTTPHeaders(bufio.NewReader(bytes.NewBufferString(raw)))
	if err != nil || status != "HTTP/1.1 200 OK" {
		t.Fatalf("headers %q %v", status, err)
	}
	if h["IPADDRESS"] != "192.0.2.55" || len(parseRoutes(h["ROUTES"])) != 2 || len(parseRoutes(h["EXCLUDE ROUTES"])) != 1 {
		t.Fatalf("unexpected headers %#v", h)
	}
}

func TestLoginSDP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/terminal/pc/userLogin" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req map[string]any
		if json.NewDecoder(r.Body).Decode(&req) != nil || req["userAccount"] != "demo" || req["userPassword"] == "" || req["clientAid"] != "0123456789abcdef0123456789abcdef" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, `{"success":true,"code":"200","data":{"clientAid":"0123456789abcdef0123456789abcdef","clientKey":"fedcba9876543210fedcba9876543210","userToken":"t","gateways":[{"gatewayIp":"192.0.2.10","gatewayPort":10443}]}}`)
	}))
	defer srv.Close()
	opts := easyconnect.Options{Server: srv.URL, Dialer: &net.Dialer{}, Timeout: 5 * time.Second, Insecure: true}
	c, err := New(opts, Options{ClientAID: "0123456789abcdef0123456789abcdef", ClientKey: "fedcba9876543210fedcba9876543210", ClientMAC: "00:11:22:33:44:55"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Login(context.Background(), "demo", "pw"); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	ld := c.login
	c.mu.Unlock()
	if ld == nil || ld.UserToken != "t" || len(ld.Gateways) != 1 || ld.Gateways[0].GatewayIP != "192.0.2.10" || ld.Gateways[0].GatewayPort != 10443 {
		t.Fatalf("unexpected login %#v", ld)
	}
}

func TestRejectInvalidPackets(t *testing.T) {
	for _, n := range []uint16{0, 19, 27, 29} {
		pkt := ipv4Packet()
		binary.BigEndian.PutUint16(pkt[2:4], n)
		if validIPv4(pkt) {
			t.Fatalf("accepted length %d", n)
		}
	}
}

func TestRejectOversizedHeaders(t *testing.T) {
	_, _, err := readHTTPHeaders(bufio.NewReader(bytes.NewReader(bytes.Repeat([]byte("x"), 65537))))
	if err == nil {
		t.Fatal("oversized header accepted")
	}
}

func TestLoginRedirect(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/terminal/pc/userLogin" {
			t.Error("redirect followed")
			return
		}
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, err := New(easyconnect.Options{Server: srv.URL, Dialer: &net.Dialer{}, Timeout: 3 * time.Second, Insecure: true}, Options{ClientAID: "test", ClientKey: "test"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Login(t.Context(), "demo", "test"); err == nil || err.Error() != "iNode SDP login HTTP status 307" {
		t.Fatalf("login: %v", err)
	}
}

func TestSilentTunnelTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	pc := &tunnelConn{conn: a, reader: bufio.NewReader(a), keepEvery: 10 * time.Millisecond}
	timer := time.AfterFunc(time.Second, func() { b.Close() })
	defer timer.Stop()
	_, err := pc.Read(make([]byte, 100))
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("expected read timeout, got %v", err)
	}
}

func TestUnconfirmedLogin(t *testing.T) {
	for _, mode := range []string{"no-reply", "partial-body"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if mode == "no-reply" {
					conn, _, _ := w.(http.Hijacker).Hijack()
					conn.Close()
					return
				}
				w.Header().Set("Content-Length", "100")
				fmt.Fprint(w, "{")
			}))
			defer srv.Close()
			c, err := New(easyconnect.Options{Server: srv.URL, Dialer: &net.Dialer{}, Timeout: 3 * time.Second, Insecure: true}, Options{ClientAID: "demo", ClientKey: "test"})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err = c.Login(t.Context(), "user", "test"); !errors.Is(err, ErrLoginUnconfirmed) {
				t.Fatal(err)
			}
		})
	}
}

func TestLongGatewayAID(t *testing.T) {
	body := fmt.Sprintf(`{"success":true,"code":"200","data":{"clientAid":"%s","userToken":"t","gateways":[{"gatewayIp":"192.0.2.10","gatewayPort":10443}]}}`, strings.Repeat("x", 33))
	_, err := parseLoginResponse(&http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, Options{})
	if err == nil {
		t.Fatal("accepted oversized AID")
	}
}
