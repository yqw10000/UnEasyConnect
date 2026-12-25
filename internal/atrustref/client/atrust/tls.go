package atrust

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	"uneasyconnect/internal/atrustref/client"
)

// NodeTLSError identifies the handshake which supplied the untrusted leaf.
type NodeTLSError struct {
	Address string
	Err     error
}

func (e *NodeTLSError) Error() string { return "aTrust node " + e.Address + ": " + e.Err.Error() }
func (e *NodeTLSError) Unwrap() error { return e.Err }

// NodeTLSErrors returns each failed node handshake in a wrapped or joined error.
// Different targets behind one advertised address can present different leaves.
func NodeTLSErrors(err error) []*NodeTLSError {
	var nodes []*NodeTLSError
	var visit func(error)
	visit = func(err error) {
		switch e := err.(type) {
		case *NodeTLSError:
			nodes = append(nodes, e)
		case interface{ Unwrap() []error }:
			for _, child := range e.Unwrap() {
				visit(child)
			}
		case interface{ Unwrap() error }:
			visit(e.Unwrap())
		}
	}
	visit(err)
	return nodes
}

func nodeTLSConfig(dialer client.UnderlayDialer, address string, fallback *tls.Config) *tls.Config {
	if provider, ok := dialer.(interface{ TunnelTLSConfig(string) *tls.Config }); ok {
		return provider.TunnelTLSConfig(address).Clone()
	}
	if provider, ok := dialer.(interface{ TLSConfig() *tls.Config }); ok {
		return provider.TLSConfig().Clone()
	}
	if fallback == nil {
		return &tls.Config{}
	}
	return fallback.Clone()
}

func (c *Client) lineTLSConfig(line nodeLine) *tls.Config {
	config := nodeTLSConfig(c.underlayDialer, line.address, c.TLSConfig)
	config.ServerName, _, _ = net.SplitHostPort(line.address)
	config.SessionTicketsDisabled = true
	if c.tlsKeyLogWriter != nil {
		config.KeyLogWriter = c.tlsKeyLogWriter
	}
	return config
}

type nodeTLSConn interface {
	net.Conn
	NetConn() net.Conn
}

func wrapNodeTLSError(address string, err error) error {
	var nodeErr *NodeTLSError
	if errors.As(err, &nodeErr) {
		return lineFailure(nodeErr)
	}
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		err = &NodeTLSError{Address: address, Err: err}
	}
	return lineFailure(err)
}

func (c *Client) dialNode(ctx context.Context, line nodeLine) (nodeTLSConn, error) {
	if c.underlayDialer == nil {
		return nil, errors.New("underlay dialer is required")
	}
	cfg := c.lineTLSConfig(line)
	if verify := cfg.VerifyConnection; verify != nil {
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			if err := verify(state); err != nil {
				return &NodeTLSError{Address: line.address, Err: err}
			}
			return nil
		}
	}
	if c.nodeTLSHandshake != nil {
		conn, err := c.nodeTLSHandshake(ctx, "tcp", line.target, c.underlayDialer.DialContext, cfg)
		if err != nil {
			return nil, wrapNodeTLSError(line.address, err)
		}
		tlsConn, ok := conn.(nodeTLSConn)
		if !ok {
			_ = conn.Close()
			return nil, lineFailure(errors.New("node TLS connection does not expose its underlying connection"))
		}
		return tlsConn, nil
	}
	rawConn, err := c.underlayDialer.DialContext(ctx, "tcp", line.target)
	if err != nil {
		return nil, lineFailure(err)
	}
	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, wrapNodeTLSError(line.address, err)
	}
	return tlsConn, nil
}
