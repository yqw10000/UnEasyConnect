package easyconnect

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	diag "uneasyconnect/internal/diagnostic"
)

// StartKeepAlive starts the three independent monitors for a long-lived L3
// tunnel. Start before handing it to the TUN or SOCKS runtime. Close cancels
// pending I/O and waits for the monitors before the login client is released.
func (c *Client) StartKeepAlive(t *Tunnel) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.sessionErrors != nil {
		return
	}
	t.sessionErrors = make(chan error, 1)
	start := func(run func(context.Context) error) {
		t.workers.Go(func() {
			err := run(t.ctx)
			if errors.Is(err, ErrSessionTerminated) {
				t.terminated.Store(true)
			}
			if err != nil && t.ctx.Err() == nil {
				select {
				case t.sessionErrors <- err:
				default:
				}
			}
		})
	}
	start(t.runControl)
	start(t.runDataHeartbeat)
	start(func(ctx context.Context) error {
		return c.runTimeQuery(ctx, t, func(ctx context.Context) (net.Conn, error) {
			return c.channelTLS(ctx, "TIMQ")
		})
	})
}

// SessionErrors is nil for tunnels without independent monitors.
func (t *Tunnel) SessionErrors() <-chan error { return t.sessionErrors }

// SessionTerminated also covers a gateway logout racing a data channel EOF.
func (t *Tunnel) SessionTerminated() bool { return t.terminated.Load() }

const timeQueryInterval = 10 * time.Second

type timeQueryState struct {
	connected        bool // A valid TIMQ handshake was seen, even if the link later failed.
	failures         int
	expires          time.Time
	fluxUp, fluxDown uint64
}

func (q *timeQueryState) deadline(timeout time.Duration) time.Time {
	d := time.Now().Add(timeout)
	if !q.expires.IsZero() && q.expires.Before(d) {
		return q.expires
	}
	return d
}

func (q *timeQueryState) expired() bool {
	return !q.expires.IsZero() && !time.Now().Before(q.expires)
}

// Preserve the gateway's last known lifetime across reconnects. A TCP
// disconnect by itself is not a reason to replay the password.
func (c *Client) runTimeQuery(ctx context.Context, t *Tunnel, dial func(context.Context) (net.Conn, error)) error {
	var q timeQueryState
	for {
		if q.expired() {
			return ErrSessionExpired
		}
		dialCtx, cancel := context.WithDeadline(ctx, q.deadline(c.timeout))
		conn, err := dial(dialCtx)
		cancel()
		if err == nil {
			err = c.serveTimeQuery(ctx, t, conn, &q)
		}
		var cert *utls.CertificateVerificationError
		var pin *FingerprintMismatch
		switch {
		case errors.Is(err, ErrSessionTerminated):
			diag.Printf(ctx, "easyconnect.timequery disconnected result=server_logout")
			return err
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, errSessionSync), errors.As(err, &cert), errors.As(err, &pin):
			diag.Printf(ctx, "easyconnect.timequery stopped result=%s", diag.Result(err))
			return err
		case errors.Is(err, ErrSessionExpired), q.expired():
			diag.Printf(ctx, "easyconnect.timequery disconnected result=expired")
			return ErrSessionExpired
		case errors.Is(err, errInvalidTimeQueryReply):
			diag.Printf(ctx, "easyconnect.timequery disconnected result=invalid_reply")
		default:
			diag.Printf(ctx, "easyconnect.timequery disconnected result=%s", diag.Result(err))
		}
		q.failures++
		if !q.connected && (q.failures >= 5 || errors.Is(err, errInvalidTimeQueryReply)) {
			// Gateways without TIMQ still have independent L3 heartbeats.
			diag.Printf(ctx, "easyconnect.timequery stopped reason=unavailable attempts=%d", q.failures)
			return nil
		}
		if q.connected && q.expires.IsZero() && q.failures >= 5 {
			return fmt.Errorf("EasyConnect TimeQuery unavailable: %w", err)
		}
		delay := time.Second
		if q.connected {
			delay = min(time.Duration(q.failures)*time.Second, timeQueryInterval)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(q.deadline(delay))):
		}
	}
}

func (c *Client) serveTimeQuery(ctx context.Context, t *Tunnel, conn net.Conn, q *timeQueryState) error {
	defer conn.Close()
	defer arm(ctx, conn)()
	if err := conn.SetDeadline(q.deadline(c.timeout)); err != nil {
		return err
	}
	reply, err := timeQueryHandshake(conn, c.session)
	if err != nil {
		return err
	}
	q.connected = true
	diag.Printf(ctx, "easyconnect.timequery connected")
	for {
		delay := timeQueryInterval
		if reply.newSession != "" {
			if err := c.syncSession(ctx, t, q, reply.newSession); err != nil {
				return err
			}
			delay = time.Second
		}
		if reply.remaining != 0 {
			q.failures = 0
			// A gateway lifetime continues to elapse while the host sleeps.
			q.expires = time.Now().Round(0).Add(time.Duration(reply.remaining) * time.Second)
			q.fluxUp, q.fluxDown = reply.fluxUp, reply.fluxDown
			diag.Printf(ctx, "easyconnect.timequery remaining_s=%d", reply.remaining)
		}
		// Leave room for a final refresh near expiry, including after a
		// reconnect where only the previous connection's lifetime is known.
		if !q.expires.IsZero() {
			delay = min(delay, max(time.Second, time.Until(q.expires)/2))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(q.deadline(delay))):
		}
		if q.expired() {
			return ErrSessionExpired
		}
		if err := conn.SetDeadline(q.deadline(c.timeout)); err != nil {
			return err
		}
		// Ordinary accounts use type 3 even when packets are flowing.
		// Windows explicitly chooses type 1 for the Anonymous account.
		reply, err = timeQueryExchange(conn, c.session, c.anonymous)
		if err != nil {
			return err
		}
	}
}

var errSessionSync = errors.New("EasyConnect 会话切换未确认，请手动重新连接")

// Only an explicit session-switch reply authorizes confirmation of the old
// session. Never send a logout request for an ordinary heartbeat or reconnect.
func (c *Client) syncSession(ctx context.Context, t *Tunnel, q *timeQueryState, next string) error {
	old := c.session
	if !validSession(next) || len(next) != l3SessionSize || next == old {
		return errSessionSync
	}
	c.session = next
	t.switchControlSession(next)
	path := fmt.Sprintf("/por/timequery.csp?msg=logout&oldsessid=%s&allocateVip=%s&fluxup=%d&fluxdown=%d",
		url.QueryEscape(old), t.IP, q.fluxUp, q.fluxDown)
	for attempt := 1; attempt <= 3; attempt++ {
		check, cancel := context.WithDeadline(ctx, q.deadline(c.timeout))
		body, err := c.requestRaw(check, http.MethodGet, path, nil)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		confirmed := err == nil && sessionSyncConfirmed(body)
		diag.Printf(ctx, "easyconnect.timequery sync attempt=%d confirmed=%t", attempt, confirmed)
		if confirmed {
			return nil
		}
		if q.expired() || attempt == 3 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(q.deadline(time.Second))):
		}
	}
	return errSessionSync
}

func sessionSyncConfirmed(body []byte) bool {
	if bytes.EqualFold(bytes.TrimSpace(body), []byte("logout=done")) {
		return true
	}
	// The web SDK also handles the acknowledgement inside an Auth response.
	var reply struct {
		XMLName xml.Name `xml:"Auth"`
		Code    string   `xml:"ErrorCode"`
		Data    string   `xml:"data"`
	}
	return xml.Unmarshal(body, &reply) == nil && (reply.Code == "" || reply.Code == "1") &&
		strings.EqualFold(strings.TrimSpace(reply.Data), "logout=done")
}
