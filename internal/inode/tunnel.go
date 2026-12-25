package inode

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func validIPv4(b []byte) bool {
	if len(b) < 20 || b[0]>>4 != 4 {
		return false
	}
	header := int(b[0]&15) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	return header >= 20 && total >= header && total == len(b)
}

// GatewayTLSError 记录证书实际所属的隧道端点。
type GatewayTLSError struct {
	Address string
	Err     error
}

func (e *GatewayTLSError) Error() string { return "iNode 隧道 " + e.Address + ": " + e.Err.Error() }
func (e *GatewayTLSError) Unwrap() error { return e.Err }

type tunnelConn struct {
	conn      net.Conn
	reader    *bufio.Reader
	timeout   time.Duration
	writeMu   sync.Mutex
	closeOnce sync.Once
	keepEvery time.Duration
}

func (p *tunnelConn) Close() error {
	var err error
	p.closeOnce.Do(func() {
		err = p.conn.Close()
	})
	return err
}

func (p *tunnelConn) keepAlive(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.timeout > 0 {
		_ = p.conn.SetWriteDeadline(time.Now().Add(p.timeout))
	}
	err := writeAll(p.conn, []byte{0x02, 0x01, 0x00, 0x00})
	if err != nil {
		_ = p.Close()
	}
	return err
}

func (p *tunnelConn) Write(b []byte) (int, error) {
	if !validIPv4(b) {
		return 0, errors.New("invalid iNode outbound IPv4 packet")
	}
	if len(b) > 65535 {
		return 0, errors.New("iNode IPv4 packet too large")
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.timeout > 0 {
		_ = p.conn.SetWriteDeadline(time.Now().Add(p.timeout))
	}
	frame := make([]byte, 4+len(b))
	frame[0] = 0x01
	frame[1] = 0x00
	binary.BigEndian.PutUint16(frame[2:4], uint16(len(b)))
	copy(frame[4:], b)
	if err := writeAll(p.conn, frame); err != nil {
		_ = p.Close()
		return 0, err
	}
	return len(b), nil
}

func (p *tunnelConn) Read(b []byte) (int, error) {
	for {
		// 帧头依次为类型、子类型和两字节大端长度。
		// 网关以 0x02/0x02 应答心跳。允许连续两个周期没有下行数据。
		if p.keepEvery > 0 {
			if err := p.conn.SetReadDeadline(time.Now().Add(3 * p.keepEvery)); err != nil {
				return 0, err
			}
		}
		var header [4]byte
		if _, err := io.ReadFull(p.reader, header[:]); err != nil {
			return 0, err
		}
		typ, sub := header[0], header[1]
		length := int(binary.BigEndian.Uint16(header[2:]))
		switch typ {
		case 0x01:
			payload := make([]byte, length)
			if _, err := io.ReadFull(p.reader, payload); err != nil {
				return 0, err
			}
			if !validIPv4(payload) {
				continue
			}
			if len(b) < len(payload) {
				return 0, io.ErrShortBuffer
			}
			return copy(b, payload), nil
		case 0x04:
			return 0, io.EOF
		case 0x02, 0x03, 0x07:
			if length > 0 {
				if _, err := io.CopyN(io.Discard, p.reader, int64(length)); err != nil {
					return 0, err
				}
			}
			continue
		default:
			return 0, fmt.Errorf("unsupported iNode tunnel frame type %d subtype %d", typ, sub)
		}
	}
}

func parseRoutes(value string) []netip.Prefix {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ';' || r == ',' || r == ' ' || r == '\t' }) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			if ip, err := netip.ParseAddr(part); err == nil && ip.Is4() {
				part = ip.String() + "/32"
			}
		}
		p, err := netip.ParsePrefix(part)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func parseDNS(value string) []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ';' || r == ',' || r == ' ' || r == '\t' }) {
		a, err := netip.ParseAddr(strings.TrimSpace(part))
		if err != nil || !a.Is4() || a.IsUnspecified() || a.IsMulticast() {
			continue
		}
		a = a.Unmap()
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// SetTunnelFingerprints 在用户确认隧道证书后更新白名单，保留已登录的会话。
func (c *Client) SetTunnelFingerprints(pins map[string]easyconnect.Fingerprints) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inode.TunnelFingerprints = pins
}

// OpenTunnel 按控制器返回的顺序连接网关，同一客户端只允许建立一条隧道。
func (c *Client) OpenTunnel(ctx context.Context) (*easyconnect.Tunnel, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("iNode client is closed")
	}
	session := c.login
	if session == nil {
		c.mu.Unlock()
		return nil, errors.New("iNode authentication required")
	}
	if c.tunnel != nil || c.opening {
		c.mu.Unlock()
		return nil, errors.New("iNode tunnel already open")
	}
	c.opening = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.opening = false
		c.mu.Unlock()
	}()
	var last error
	var certFailure *GatewayTLSError
	for _, gateway := range session.Gateways {
		tun, err := c.openGateway(ctx, session, gateway)
		if err == nil {
			return tun, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return nil, err
		}
		var handshake *GatewayTLSError
		if errors.As(err, &handshake) {
			certFailure = handshake
		}
		last = err
	}
	if certFailure != nil {
		return nil, certFailure
	}
	return nil, last
}

func (c *Client) openGateway(ctx context.Context, session *loginData, gateway loginGateway) (*easyconnect.Tunnel, error) {
	if gateway.GatewayIP == "" || gateway.GatewayPort < 1 {
		return nil, errors.New("invalid iNode gateway")
	}
	gatewayAddr := net.JoinHostPort(gateway.GatewayIP, strconv.Itoa(gateway.GatewayPort))

	// 控制器与隧道网关分别授权，网关放行 TCP 连接需要短暂等待。
	knockCtx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	err := sendKnock(knockCtx, c.opts.Dialer, gateway.GatewayIP, session.KnockPort, gateway.GatewayPort, session.ClientAID, session.ClientKey)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("iNode SPA knock: %w", err)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(800 * time.Millisecond):
	}

	conn, err := c.dialGateway(ctx, gatewayAddr, gateway.GatewayIP)
	if err != nil {
		return nil, err
	}
	return c.handshake(ctx, session, conn, gatewayAddr)
}

// handshake 在 NET_EXTEND 成功后将连接交给隧道，失败时由当前调用释放。
func (c *Client) handshake(ctx context.Context, session *loginData, conn net.Conn, gatewayAddr string) (*easyconnect.Tunnel, error) {
	established := false
	defer func() {
		if !established {
			_ = conn.Close()
		}
	}()

	setupCtx, cancelSetup := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancelSetup()
	if deadline, ok := setupCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(setupCtx, func() { _ = conn.Close() })
	defer stop()

	reader := bufio.NewReaderSize(conn, 64<<10)
	cookie := "ctxname@default+_sdp_session@" + session.UserToken
	req := fmt.Sprintf("NET_EXTEND / HTTP/1.1\r\nHost: %s\r\nUser-Agent: SSLVPN-Client/7.0\r\nCookie: svpnginfo=%s\r\nMAC-Address: %s\r\n\r\n", gatewayAddr, cookie, session.ClientMAC)
	if err := writeAll(conn, []byte(req)); err != nil {
		return nil, fmt.Errorf("iNode tunnel handshake write: %w", err)
	}
	status, headers, err := readHTTPHeaders(reader)
	if err != nil {
		return nil, err
	}
	if fields := strings.Fields(status); len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") || fields[1] != "200" {
		return nil, fmt.Errorf("iNode tunnel handshake rejected: %s", status)
	}
	ip := parseIPv4(headers["IPADDRESS"])
	if !ip.IsValid() {
		return nil, errors.New("iNode tunnel handshake returned no IPv4 address")
	}
	res := easyconnect.Resources{
		Routes: parseRoutes(headers["ROUTES"]),
		Bypass: parseRoutes(headers["EXCLUDE ROUTES"]),
		DNS:    parseDNS(headers["DNS"]),
	}
	keep := 30
	if v, err := strconv.ParseUint(strings.TrimSpace(headers["KEEPALIVETIME"]), 10, 31); err == nil && v > 0 {
		keep = int(v)
	}
	interval := time.Duration(keep) * time.Second / 2
	packets := &tunnelConn{
		conn:      conn,
		reader:    reader,
		timeout:   c.opts.Timeout,
		keepEvery: interval,
	}
	if !stop() || setupCtx.Err() != nil {
		_ = packets.Close()
		return nil, setupCtx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	// 网络握手期间允许关闭客户端，发布隧道前需再次确认会话归属。
	c.mu.Lock()
	if c.closed || c.login != session {
		c.mu.Unlock()
		return nil, errors.New("iNode session closed or changed")
	}
	c.tunnel = packets
	c.res = res
	c.mu.Unlock()
	established = true
	return &easyconnect.Tunnel{IP: ip, PacketConn: packets}, nil
}

func (c *Client) dialGateway(ctx context.Context, gatewayAddr, host string) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dialCtx, cancelDial := context.WithTimeout(ctx, c.opts.Timeout)
		raw, err := c.opts.Dialer.DialContext(dialCtx, "tcp", gatewayAddr)
		cancelDial()
		if err == nil {
			// 控制器的指纹只能用于登录，隧道按实际 host:port 单独验证。
			opts := c.opts
			c.mu.Lock()
			opts.Fingerprints = c.inode.TunnelFingerprints[gatewayAddr]
			c.mu.Unlock()
			cfg := opts.GatewayTLSConfig()
			cfg.ServerName = host
			tlsConn := tls.Client(raw, cfg)
			hsCtx, cancelHS := context.WithTimeout(ctx, c.opts.Timeout)
			err = tlsConn.HandshakeContext(hsCtx)
			cancelHS()
			if err == nil {
				return tlsConn, nil
			}
			_ = raw.Close()
			var mismatch *easyconnect.FingerprintMismatch
			var invalid *tls.CertificateVerificationError
			if errors.As(err, &mismatch) || errors.As(err, &invalid) {
				return nil, &GatewayTLSError{Address: gatewayAddr, Err: err}
			}
			return nil, err
		}
		if attempt == 2 {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// KeepAliveInterval 由公共会话循环调度，使用网关超时时间的一半。
func (c *Client) KeepAliveInterval() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tunnel == nil {
		return time.Minute
	}
	return c.tunnel.keepEvery
}

func readHTTPHeaders(r *bufio.Reader) (string, map[string]string, error) {
	// 与隧道数据共用缓冲区，限制响应头大小并保留已预读的数据帧。
	remaining := 64 << 10
	readLine := func() (string, error) {
		line, err := r.ReadSlice('\n')
		remaining -= len(line)
		if remaining < 0 || errors.Is(err, bufio.ErrBufferFull) {
			return "", errors.New("iNode handshake headers too large")
		}
		return string(line), err
	}
	status, err := readLine()
	if err != nil {
		return "", nil, err
	}
	status = strings.TrimRight(status, "\r\n")
	headers := make(map[string]string)
	for {
		line, err := readLine()
		if err != nil {
			return "", nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])
		headers[key] = val
	}
	return status, headers, nil
}
