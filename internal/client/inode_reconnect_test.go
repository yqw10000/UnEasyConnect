package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/inode"
)

// 首次隧道由网关主动关闭，第二次握手必须携带重新登录得到的令牌。
func TestInodeReconnectAfterGatewayClose(t *testing.T) {
	var logins, tunnels atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			if r.URL.Path != "/api/terminal/pc/userLogin" {
				http.NotFound(w, r)
				return
			}
			_, port, err := net.SplitHostPort(r.Host)
			if err != nil {
				t.Error(err)
				return
			}
			fmt.Fprintf(w, `{"success":true,"code":"200","data":{"userToken":"token-%d","gateways":[{"gatewayIp":"127.0.0.1","gatewayPort":%s}]}}`, logins.Add(1), port)
		case "NET_EXTEND":
			attempt := tunnels.Add(1)
			if r.Header.Get("Cookie") != fmt.Sprintf("svpnginfo=ctxname@default+_sdp_session@token-%d", attempt) {
				t.Error("隧道未使用本次登录的令牌")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.%d\r\n\r\n", attempt)
			if attempt == 1 {
				rw.Write([]byte{4, 0, 0, 0})
			}
			if err := rw.Flush(); err != nil {
				t.Error(err)
				return
			}
			if attempt == 2 {
				io.Copy(io.Discard, rw)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	cfg := Config{
		Protocol: "inode", Server: server.URL, Username: "demo", Password: "test",
		InodeClientAID: "demo", InodeClientKey: "test-key", InodeClientSN: "test-sn", InodeClientMAC: "02:00:00:00:00:01",
		Mode: "socks", Listen: "127.0.0.1:0", Outbound: "direct", Timeout: "3s", Insecure: true, Reconnect: true,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var states []bool
	err := connect(ctx, cfg, "", io.Discard, func(ready bool) {
		states = append(states, ready)
		if ready && len(states) >= 3 {
			cancel()
		}
	})
	if err != nil || !reflect.DeepEqual(states, []bool{true, false, true}) || logins.Load() != 2 || tunnels.Load() != 2 {
		t.Fatalf("连接状态 %v，登录 %d 次，建隧道 %d 次，错误 %v", states, logins.Load(), tunnels.Load(), err)
	}
}

func TestInodeTunnelPinScope(t *testing.T) {
	const addr = "node.example:10443"
	draft := strings.Replace(minimalConfig, "protocol: easyconnect", "protocol: inode\n  inode: {client_aid: demo, client_key: test}", 1)
	if _, err := loadConfig(writeConfig(t, strings.Replace(draft, "demo", strings.Repeat("a", 33), 1))); err == nil {
		t.Fatal("accepted oversized AID")
	}
	path := writeConfig(t, draft)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	ui := &recordCertificateUI{selection: []int{0}}
	cfg.session = &session{manager: &Manager{CertificateUI: ui}}
	failure := &inode.GatewayTLSError{Address: addr, Err: &easyconnect.FingerprintMismatch{Certificates: []easyconnect.GatewayCertificate{{SHA256: strings.Repeat("BB", 32)}}}}
	if err := cfg.confirmGateway(t.Context(), failure); err != nil {
		t.Fatal(err)
	}
	saved, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.fingerprints) != 0 || len(saved.tunnelPins[addr]) != 1 || ui.requests[0].Entries[0].Address != addr {
		t.Fatal("wrong certificate scope")
	}
}

func TestInodeReconnectStopsOnLostReply(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer srv.Close()
	cfg := Config{Protocol: "inode", Server: srv.URL, Username: "user", Password: "test", InodeClientAID: "demo", InodeClientKey: "test", Outbound: "direct", Timeout: "3s", Mode: "socks", Insecure: true}
	err := runConfigured(t.Context(), &cfg, "", io.Discard, true, nil)
	if !errors.Is(err, inode.ErrLoginUnconfirmed) || retrySession(err) {
		t.Fatalf("unexpected retry decision: %v", err)
	}
}
