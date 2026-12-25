package atrust

import (
	"context"
	"errors"
	"crypto/tls"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	client "uneasyconnect/internal/atrustref/client"
)

func sameHost(a, b string) bool {
	a = strings.TrimSuffix(strings.ToLower(a), ".")
	b = strings.TrimSuffix(strings.ToLower(b), ".")
	if a == b {
		return true
	}
	aa, err := netip.ParseAddr(a)
	if err != nil {
		return false
	}
	bb, err := netip.ParseAddr(b)
	if err != nil {
		return false
	}
	return aa.Unmap() == bb.Unmap()
}

func convertTLSCertificates(in []tls.Certificate) []utls.Certificate {
	if len(in) == 0 {
		return nil
	}
	out := make([]utls.Certificate, 0, len(in))
	for _, cert := range in {
		u := utls.Certificate{
			Certificate:                 cert.Certificate,
			PrivateKey:                  cert.PrivateKey,
			OCSPStaple:                  cert.OCSPStaple,
			SignedCertificateTimestamps: cert.SignedCertificateTimestamps,
			Leaf:                        cert.Leaf,
		}
		if len(cert.SupportedSignatureAlgorithms) > 0 {
			u.SupportedSignatureAlgorithms = make([]utls.SignatureScheme, len(cert.SupportedSignatureAlgorithms))
			for i, scheme := range cert.SupportedSignatureAlgorithms {
				u.SupportedSignatureAlgorithms[i] = utls.SignatureScheme(scheme)
			}
		}
		out = append(out, u)
	}
	return out
}

func toTLSConnectionState(state utls.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{
		Version:                     state.Version,
		HandshakeComplete:           state.HandshakeComplete,
		DidResume:                   state.DidResume,
		CipherSuite:                 state.CipherSuite,
		NegotiatedProtocol:          state.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  state.NegotiatedProtocolIsMutual,
		ServerName:                  state.ServerName,
		PeerCertificates:            state.PeerCertificates,
		VerifiedChains:              state.VerifiedChains,
		SignedCertificateTimestamps: state.SignedCertificateTimestamps,
		OCSPResponse:                state.OCSPResponse,
		TLSUnique:                   state.TLSUnique,
	}
}

func standardTLSHandshake(ctx context.Context, network, addr string, dial client.DialContextFunc, cfg *tls.Config) (net.Conn, error) {
	raw, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		raw.Close()
		return nil, err
	}
	var tlsCfg *tls.Config
	if cfg == nil {
		tlsCfg = &tls.Config{}
	} else {
		tlsCfg = cfg.Clone()
	}
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = host
	}
	conn := tls.Client(raw, tlsCfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// insertSPAExtension places ext before trailing padding or PSK extensions so
// ClientHello ordering remains valid under TLS 1.3 (RFC 8446).
func insertSPAExtension(exts []utls.TLSExtension, ext utls.TLSExtension) []utls.TLSExtension {
	idx := len(exts)
	for i, e := range exts {
		switch e.(type) {
		case *utls.UtlsPaddingExtension, utls.PreSharedKeyExtension:
			idx = i
			goto insert
		}
	}
insert:
	out := make([]utls.TLSExtension, 0, len(exts)+1)
	out = append(out, exts[:idx]...)
	out = append(out, ext)
	out = append(out, exts[idx:]...)
	return out
}

func newSPATLSHandshake(host string, port int, secret string, timeout time.Duration) client.TLSHandshakeFunc {
	return newSPATLSHandshakeMatch(secret, timeout, func(targetHost string, targetPort int) bool {
		return targetPort == port && sameHost(targetHost, host)
	})
}

func newSPANodeTLSHandshake(secret string, timeout time.Duration) client.TLSHandshakeFunc {
	return newSPATLSHandshakeMatch(secret, timeout, func(string, int) bool { return true })
}

func newSPATLSHandshakeMatch(secret string, timeout time.Duration, allow func(string, int) bool) client.TLSHandshakeFunc {
	return func(ctx context.Context, network, addr string, dial client.DialContextFunc, cfg *tls.Config) (net.Conn, error) {
		targetHost, targetPortText, err := net.SplitHostPort(addr)
		if err != nil {
			return standardTLSHandshake(ctx, network, addr, dial, cfg)
		}
		targetPort, err := strconv.Atoi(targetPortText)
		if err != nil || !allow(targetHost, targetPort) {
			return standardTLSHandshake(ctx, network, addr, dial, cfg)
		}
		raw, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		token, err := buildSPAToken(secret, time.Now())
		if err != nil {
			raw.Close()
			return nil, err
		}
		serverName := targetHost
		if cfg != nil && cfg.ServerName != "" {
			serverName = cfg.ServerName
		}
		ucfg := &utls.Config{
			ServerName: serverName,
			NextProtos: []string{"http/1.1"},
			MinVersion: utls.VersionTLS12,
		}
		if cfg != nil {
			ucfg.RootCAs = cfg.RootCAs
			ucfg.InsecureSkipVerify = cfg.InsecureSkipVerify
			ucfg.Certificates = convertTLSCertificates(cfg.Certificates)
			ucfg.KeyLogWriter = cfg.KeyLogWriter
			if cfg.MinVersion != 0 {
				ucfg.MinVersion = cfg.MinVersion
			}
			if cfg.MaxVersion != 0 {
				ucfg.MaxVersion = cfg.MaxVersion
			}
			if cfg.VerifyConnection != nil {
				verify := cfg.VerifyConnection
				ucfg.VerifyConnection = func(state utls.ConnectionState) error {
					return verify(toTLSConnectionState(state))
				}
			}
		}
		conn := utls.UClient(raw, ucfg, utls.HelloChrome_Auto)
		if err := conn.BuildHandshakeState(); err != nil {
			raw.Close()
			return nil, err
		}
		for _, ext := range conn.Extensions {
			if alpn, ok := ext.(*utls.ALPNExtension); ok {
				alpn.AlpnProtocols = []string{"http/1.1"}
			}
		}
		conn.Extensions = insertSPAExtension(conn.Extensions, &utls.GenericExtension{Id: spaTokenExtension, Data: token})
		if err := conn.MarshalClientHello(); err != nil {
			raw.Close()
			return nil, err
		}
		hsCtx := ctx
		var cancel context.CancelFunc
		if timeout > 0 {
			hsCtx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		if deadline, ok := hsCtx.Deadline(); ok {
			_ = raw.SetDeadline(deadline)
		}
		if err := conn.HandshakeContext(hsCtx); err != nil {
			conn.Close()
			var uErr *utls.CertificateVerificationError
			if errors.As(err, &uErr) {
				return nil, &tls.CertificateVerificationError{
					UnverifiedCertificates: uErr.UnverifiedCertificates,
					Err:                    uErr.Err,
				}
			}
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
}
