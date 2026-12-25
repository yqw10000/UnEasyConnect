package inode

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

var ErrLoginUnconfirmed = errors.New("iNode 登录结果未确认，请手动连接")

// Options 保存 iNode 设备身份，AID 和密钥由配置提供。
type Options struct {
	TunnelFingerprints map[string]easyconnect.Fingerprints
	ClientAID          string
	ClientKey          string
	ClientSN           string
	ClientMAC          string
	ClientVersion      string
	KnockPort          int
}

type loginGateway struct {
	GatewayIP   string `json:"gatewayIp"`
	GatewayPort int    `json:"gatewayPort"`
}

type loginData struct {
	ClientAID string
	ClientKey string
	UserToken string
	Gateways  []loginGateway
	ClientMAC string
	KnockPort int
}

// Client 持有一次登录和隧道会话。断线重连由公共会话层创建新客户端。
type Client struct {
	opts           easyconnect.Options
	inode          Options
	http           *http.Client
	baseURL        *url.URL
	controllerPort int

	mu      sync.Mutex
	login   *loginData
	tunnel  *tunnelConn
	res     easyconnect.Resources
	closed  bool
	opening bool
}

func New(o easyconnect.Options, inodeOpts Options) (*Client, error) {
	u, err := url.Parse(o.Server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("iNode server must be https://host[:port]")
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid iNode port")
		}
	}
	if o.Dialer == nil || o.Timeout <= 0 {
		return nil, errors.New("iNode requires a dialer and positive timeout")
	}
	cfg := o.GatewayTLSConfig()
	cfg.ServerName = u.Hostname()
	tr := &http.Transport{
		DialContext:            o.Dialer.DialContext,
		TLSClientConfig:        cfg,
		TLSHandshakeTimeout:    o.Timeout,
		ResponseHeaderTimeout:  o.Timeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &Client{
		opts:           o,
		inode:          inodeOpts,
		baseURL:        u,
		controllerPort: port,
		http: &http.Client{
			Transport: tr,
			Timeout:   o.Timeout,
			// 登录请求体含设备密钥和密码，禁止向重定向地址重发。
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Close 先解除会话关联，再释放连接，避免在锁内等待网络操作。
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	tunnel := c.tunnel
	c.tunnel = nil
	c.login = nil
	c.res = easyconnect.Resources{}
	c.mu.Unlock()
	if tunnel != nil {
		_ = tunnel.Close()
	}
	c.http.CloseIdleConnections()
}

func (c *Client) Login(ctx context.Context, user, password string) error {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return errors.New("iNode client is closed")
	}
	session, err := c.loginRequest(ctx, user, password)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("iNode client is closed")
	}
	c.login = session
	return nil
}

// 只为当前登录补全设备信息，保留原始配置供后续会话使用。
func (c *Client) identity(host string) Options {
	c.mu.Lock()
	device := c.inode
	c.mu.Unlock()
	device.ClientAID = strings.TrimSpace(device.ClientAID)
	device.ClientKey = strings.TrimSpace(device.ClientKey)
	if device.ClientSN = strings.TrimSpace(device.ClientSN); device.ClientSN == "" {
		device.ClientSN = localMachineID()
	}
	if device.ClientMAC = strings.TrimSpace(device.ClientMAC); device.ClientMAC == "" {
		device.ClientMAC = localMAC(host)
	}
	if device.ClientMAC == "" {
		device.ClientMAC = "02:00:00:00:00:01"
	}
	if device.ClientVersion = strings.TrimSpace(device.ClientVersion); device.ClientVersion == "" {
		device.ClientVersion = "7.3.0"
	}
	if device.KnockPort < 1 || device.KnockPort > 65535 {
		device.KnockPort = 8000
	}
	return device
}

func (c *Client) loginRequest(ctx context.Context, user, password string) (*loginData, error) {
	user = strings.TrimSpace(user)
	if user == "" || password == "" {
		return nil, errors.New("iNode requires username and password")
	}
	host := c.baseURL.Hostname()
	device := c.identity(host)
	if device.ClientAID == "" || device.ClientKey == "" {
		return nil, errors.New("请配置 vpn.inode.client_aid 和 vpn.inode.client_key")
	}
	if len(device.ClientAID) > 32 {
		return nil, errors.New("iNode AID 不能超过 32 字节")
	}
	srcIP := localSourceIP(host)
	if srcIP == "" {
		srcIP = "127.0.0.1"
	}
	knockCtx, cancelKnock := context.WithTimeout(ctx, c.opts.Timeout)
	err := sendKnock(knockCtx, c.opts.Dialer, host, 60001, c.controllerPort, device.ClientAID, device.ClientKey)
	cancelKnock()
	if err != nil {
		return nil, fmt.Errorf("iNode SDP knock: %w", err)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(500 * time.Millisecond):
	}
	osType := 1
	reqBody := map[string]any{
		"userAccount":   user,
		"userPassword":  base64.StdEncoding.EncodeToString([]byte(password)),
		"clientAid":     device.ClientAID,
		"clientMac":     device.ClientMAC,
		"clientSn":      device.ClientSN,
		"clientPrivate": device.ClientKey,
		"clientVersion": device.ClientVersion,
		"clientSrcIp":   srcIP,
		"clientOsType":  osType,
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	endpoint := strings.TrimRight(c.baseURL.String(), "/") + "/api/terminal/pc/userLogin"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("charsets", "utf-8")
	req.Header.Set("User-Agent", "iNode/7.0")
	// 请求头开始写入后，传输失败无法证明控制器未处理登录。
	var started atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{WroteHeaders: func() { started.Store(true) }}))
	resp, err := diag.Do(ctx, c.http, req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		if started.Load() {
			return nil, fmt.Errorf("%w: %w", ErrLoginUnconfirmed, err)
		}
		return nil, fmt.Errorf("iNode SDP login transport: %w", err)
	}
	defer resp.Body.Close()
	return parseLoginResponse(resp, device)
}

// 控制器可下发本次隧道专用的身份信息，缺省时沿用登录凭据。
func parseLoginResponse(resp *http.Response, device Options) (*loginData, error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLoginUnconfirmed, err)
	}
	if len(data) > 1<<20 {
		return nil, errors.New("iNode SDP login response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("iNode SDP login HTTP status %d", resp.StatusCode)
	}
	var parsed struct {
		Success bool   `json:"success"`
		Code    string `json:"code"`
		Data    *struct {
			ClientAID string         `json:"clientAid"`
			UserToken string         `json:"userToken"`
			ClientKey string         `json:"clientKey"`
			Gateways  []loginGateway `json:"gateways"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, errors.New("invalid iNode SDP login response")
	}
	if !parsed.Success || parsed.Code != "200" || parsed.Data == nil {
		code := parsed.Code
		if code == "" {
			code = "unknown"
		}
		return nil, fmt.Errorf("iNode SDP login failed (code %s)", code)
	}
	gateways := make([]loginGateway, 0, len(parsed.Data.Gateways))
	for _, g := range parsed.Data.Gateways {
		if g.GatewayIP == "" || g.GatewayPort < 1 || g.GatewayPort > 65535 {
			continue
		}
		gateways = append(gateways, g)
	}
	if len(gateways) == 0 {
		return nil, errors.New("iNode SDP login returned no VPN gateway")
	}
	if strings.ContainsAny(parsed.Data.UserToken, "\r\n") || parsed.Data.UserToken == "" {
		return nil, errors.New("iNode SDP login returned an invalid user token")
	}
	if parsed.Data.ClientAID != "" {
		if len(parsed.Data.ClientAID) > 32 {
			return nil, errors.New("iNode 网关 AID 超过 32 字节")
		}
		device.ClientAID = parsed.Data.ClientAID
	}
	if parsed.Data.ClientKey != "" {
		device.ClientKey = parsed.Data.ClientKey
	}
	return &loginData{
		ClientAID: device.ClientAID,
		ClientKey: device.ClientKey,
		UserToken: parsed.Data.UserToken,
		Gateways:  gateways,
		ClientMAC: device.ClientMAC,
		KnockPort: device.KnockPort,
	}, nil
}

func localSourceIP(host string) string {
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(host, "80"), 2*time.Second)
	if err == nil {
		defer conn.Close()
		if a, ok := conn.LocalAddr().(*net.UDPAddr); ok && a.IP != nil && a.IP.To4() != nil {
			return a.IP.String()
		}
	}
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if ip4 := ipnet.IP.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
				return ip4.String()
			}
		}
	}
	return ""
}

func localMAC(host string) string {
	ip := parseIPv4(localSourceIP(host))
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if len(iface.HardwareAddr) != 6 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if a, ok := netip.AddrFromSlice(ipnet.IP); ok && a.Unmap() == ip && ip.Is4() {
				return formatMAC(iface.HardwareAddr)
			}
		}
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 && len(iface.HardwareAddr) == 6 {
			return formatMAC(iface.HardwareAddr)
		}
	}
	return ""
}

func formatMAC(hw net.HardwareAddr) string {
	if len(hw) != 6 {
		return ""
	}
	parts := make([]string, 6)
	for i, b := range hw {
		parts[i] = strings.ToUpper(fmt.Sprintf("%02x", b))
	}
	return strings.Join(parts, ":")
}

func parseIPv4(s string) netip.Addr {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() {
		return netip.Addr{}
	}
	return a.Unmap()
}

func localMachineID() string {
	host, _ := os.Hostname()
	sum := sha1.Sum([]byte("inode:" + host))
	return hex.EncodeToString(sum[:8]) + strings.ToUpper(strings.ReplaceAll(localMAC(""), ":", ""))
}

func (c *Client) Resources() (easyconnect.Resources, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.res, nil
}

func (c *Client) KeepAlive(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	t := c.tunnel
	c.mu.Unlock()
	if t == nil {
		return errors.New("iNode tunnel not open")
	}
	return t.keepAlive(ctx)
}
