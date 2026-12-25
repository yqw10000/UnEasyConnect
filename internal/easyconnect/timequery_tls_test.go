package easyconnect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// crypto/tls does not expose the ClientHello session ID to a server.
type timeQueryHelloConn struct {
	net.Conn
	received bytes.Buffer
}

func (c *timeQueryHelloConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received.Write(p[:n])
	return n, err
}

func newTimeQueryTLSPipe(t *testing.T, p *tlsTestPKI, dialer *timeQueryTestDialer, host string, pins Fingerprints) (*Client, *tls.Conn, *timeQueryHelloConn) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(p.root)
	c, err := New(Options{
		Server: "https://vpn.example", Dialer: dialer,
		RootCAs: roots, Fingerprints: pins, Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.session = wireTestSession
	c.http.Transport = rejectTimeQueryHTTP(t)
	cert := p.leaf(t, host, false, false)
	cert.Certificate = append(cert.Certificate, p.intermediate.Raw)
	var raw net.Conn
	dialer.conn, raw = net.Pipe()
	t.Cleanup(func() { raw.Close() })
	if err := raw.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		t.Fatal(err)
	}
	capture := &timeQueryHelloConn{Conn: raw}
	server := tls.Server(capture, &tls.Config{
		Certificates: []tls.Certificate{cert}, CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
		MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11,
	})
	return c, server, capture
}

func TestTimeQueryTLSKeepAlive(t *testing.T) {
	p := newTLSTestPKI(t)
	wrongPin := Fingerprints{sha256.Sum256(p.intermediate.Raw): {}}
	for _, tc := range []struct {
		name, hostname string
		pins           Fingerprints
		certError      any // errors.As target, nil for a trusted certificate
	}{
		{"server shutdown", "vpn.example", nil, nil},
		{"wrong hostname", "other.example", nil, new(x509.HostnameError)},
		{"wrong fingerprint", "vpn.example", wrongPin, new(*FingerprintMismatch)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dialer := &timeQueryTestDialer{}
			c, server, capture := newTimeQueryTLSPipe(t, p, dialer, tc.hostname, tc.pins)
			defer c.Close()

			control, peer := net.Pipe()
			defer peer.Close()
			ctx, cancel := context.WithCancel(t.Context())
			tunnel := &Tunnel{ctx: ctx, cancel: cancel, control: control}
			defer tunnel.Close()
			c.StartKeepAlive(tunnel)
			err := server.Handshake()
			// TLS record header, handshake header, version and random precede
			// the one-byte length and the 32-byte channel marker.
			hello := capture.received.Bytes()
			var marker [32]byte
			copy(marker[:], "TIMQ")
			if len(hello) < 76 || hello[0] != 22 || hello[5] != 1 ||
				hello[43] != 32 || !bytes.Equal(hello[44:76], marker[:]) ||
				bytes.Contains(hello, []byte(wireTestSession)) {
				t.Fatal("unexpected TIMQ ClientHello or exposed session")
			}

			if tc.certError != nil {
				if err == nil {
					t.Fatal("TLS handshake succeeded with an invalid certificate")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				queryReply(t, server, wireTestSession, 4, 3, 0, "")
				var extra [1]byte
				if n, err := server.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatal("TIMQ channel did not close after shutdown")
				}
			}
			select {
			case err := <-tunnel.SessionErrors():
				if tc.certError != nil {
					if !errors.As(err, tc.certError) {
						t.Fatalf("unexpected TLS rejection: %v", err)
					}
				} else if !errors.Is(err, ErrSessionTerminated) {
					t.Fatalf("unexpected session result: %v", err)
				}
			case <-time.After(c.timeout):
				t.Fatal("TIMQ did not stop")
			}
			tunnel.Close()
			if dialer.calls != 1 {
				t.Fatal("retried after a terminal TIMQ result")
			}
		})
	}
}
