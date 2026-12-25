package inode

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func TestOpenTunnelMock(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind UDP: %v", err)
	}
	defer udp.Close()
	udpPort := udp.LocalAddr().(*net.UDPAddr).Port
	knockCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 256)
		n, _, err := udp.ReadFrom(buf)
		if err == nil {
			knockCh <- append([]byte(nil), buf[:n]...)
		}
	}()

	var gwPort int
	gw := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "NET_EXTEND" {
			http.Error(w, "bad method", http.StatusBadRequest)
			return
		}
		if r.Header.Get("Cookie") != "svpnginfo=ctxname@default+_sdp_session@tok" {
			http.Error(w, "bad cookie", http.StatusForbidden)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_ = rw.Flush()
		_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.55\r\nSUBNETMASK: 24\r\nROUTES: 192.168.100.0/24;192.168.210.6/32\r\nGATEWAY: 192.168.200.1\r\nKEEPALIVETIME: 30\r\nContent-Length: 0\r\n\r\n")
		_ = rw.Flush()
		// 在握手后的同一连接上验证双向数据帧。
		var hdr [4]byte
		if _, err := io.ReadFull(rw, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[2:4]))
		payload := make([]byte, n)
		if _, err := io.ReadFull(rw, payload); err != nil {
			return
		}
		if hdr[0] != 1 || !validIPv4(payload) {
			t.Errorf("bad frame %x", hdr[:])
			return
		}
		resp := ipv4Packet()
		_, _ = rw.Write([]byte{1, 0, 0, byte(len(resp))})
		_, _ = rw.Write(resp)
		_ = rw.Flush()
		time.Sleep(200 * time.Millisecond)
	}))
	defer gw.Close()
	gwHost, portText, _ := net.SplitHostPort(gw.Listener.Addr().String())
	_, _ = fmt.Sscanf(portText, "%d", &gwPort)
	if gwHost != "127.0.0.1" {
		t.Fatalf("unexpected host %s", gwHost)
	}

	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/terminal/pc/userLogin" {
			http.NotFound(w, r)
			return
		}
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req["userAccount"] != "demo" || req["clientPrivate"] != "fedcba9876543210fedcba9876543210" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		resp := map[string]any{"success": true, "code": "200", "data": map[string]any{
			"clientAid": "0123456789abcdef0123456789abcdef",
			"clientKey": "fedcba9876543210fedcba9876543210",
			"userToken": "tok",
			"gateways":  []map[string]any{{"gatewayIp": "127.0.0.1", "gatewayPort": gwPort}},
		}}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer ctrl.Close()
	c, err := New(easyconnect.Options{Server: ctrl.URL, Dialer: &net.Dialer{}, Timeout: 3 * time.Second, Insecure: true}, Options{
		ClientAID: "0123456789abcdef0123456789abcdef", ClientKey: "fedcba9876543210fedcba9876543210", ClientMAC: "00:11:22:33:44:55", KnockPort: udpPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Login(context.Background(), "demo", "password"); err != nil {
		t.Fatal(err)
	}
	tun, err := c.OpenTunnel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-knockCh:
	case <-time.After(time.Second):
		t.Fatal("missing UDP knock")
	}
	if tun.IP.String() != "192.0.2.55" {
		t.Fatalf("ip %s", tun.IP)
	}
	out := ipv4Packet()
	if _, err := tun.PacketConn.Write(out); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	got, err := tun.PacketConn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got == 0 || !bytes.Equal(buf[:got], ipv4Packet()) {
		t.Fatalf("unexpected response %x", buf[:got])
	}
	res, _ := c.Resources()
	if len(res.Routes) != 2 || res.Routes[0].String() != "192.168.100.0/24" {
		t.Fatalf("routes %#v", res.Routes)
	}
}

func TestCloseDuringTunnelHandshake(t *testing.T) {
	session := &loginData{UserToken: "test"}
	c := &Client{opts: easyconnect.Options{Timeout: 3 * time.Second}, login: session, http: &http.Client{}}
	local, peer := net.Pipe()
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(4 * time.Second))
	result := make(chan error, 1)
	go func() {
		_, err := c.handshake(t.Context(), session, local, "gateway.invalid")
		result <- err
	}()
	// 读完握手请求再关闭客户端，确保响应到达时会话已经失效。
	if _, _, err := readHTTPHeaders(bufio.NewReader(peer)); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, err := io.WriteString(peer, "HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil || c.tunnel != nil {
		t.Fatal("关闭后仍然发布了隧道")
	}
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("握手连接未释放: %v", err)
	}
}

func TestCloseReleasesTunnel(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	tunnel := &tunnelConn{conn: local, reader: bufio.NewReader(local)}
	c := &Client{http: &http.Client{}, tunnel: tunnel, login: &loginData{}}
	readErr := make(chan error, 1)
	go func() {
		_, err := tunnel.Read(make([]byte, 64))
		readErr <- err
	}()
	// 写入部分帧头，使读取方等待剩余字节。
	peer.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := peer.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	c.Close()
	c.Close()
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("未完整接收的帧被当作有效数据")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("关闭客户端后读取仍在阻塞")
	}
	if c.login != nil || c.tunnel != nil || c.KeepAlive(t.Context()) == nil {
		t.Fatal("关闭后仍保留活动会话")
	}
	if _, err := c.OpenTunnel(t.Context()); err == nil {
		t.Fatal("已关闭客户端仍可打开隧道")
	}
	if err := c.Login(t.Context(), "demo", "password"); err == nil {
		t.Fatal("已关闭客户端仍可登录")
	}
}

func TestTunnelNeverInheritsControllerPin(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	host, _, _ := net.SplitHostPort(addr)
	pins := easyconnect.Fingerprints{sha256.Sum256(srv.Certificate().Raw): {}}
	c, err := New(easyconnect.Options{Server: srv.URL, Dialer: &net.Dialer{}, Timeout: 3 * time.Second, Fingerprints: pins}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetTunnelFingerprints(map[string]easyconnect.Fingerprints{"other.example:443": pins})
	conn, err := c.dialGateway(t.Context(), addr, host)
	if conn != nil {
		conn.Close()
	}
	var failure *GatewayTLSError
	if !errors.As(err, &failure) || failure.Address != addr {
		t.Fatal("unexpected tunnel trust", err)
	}
	c.SetTunnelFingerprints(map[string]easyconnect.Fingerprints{addr: pins})
	conn, err = c.dialGateway(t.Context(), addr, host)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
