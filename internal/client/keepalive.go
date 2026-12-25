package client

import (
	"context"
	"fmt"
	"io"
	"time"

	"uneasyconnect/internal/atrust"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/inode"
)

type keepaliveTimer struct {
	ticks    <-chan time.Time
	cancel   func()
	request  func(context.Context) error
	sentOnly bool
}

// Only protocols with a periodic check need a session-loop timer.
// EasyConnect manages its own command, data and TimeQuery connections.
func newKeepaliveTimer(c vpnClient) keepaliveTimer {
	periodic, ok := c.(interface{ KeepAlive(context.Context) error })
	if !ok {
		return keepaliveTimer{} // nil ticks disable the select case.
	}
	_, sentOnly := c.(*inode.Client)
	if _, ok := c.(*atrust.Client); ok && macSessionState != nil {
		ticks, stop := resumeTicks(macSessionState)
		return keepaliveTimer{ticks: ticks, cancel: stop, request: periodic.KeepAlive, sentOnly: sentOnly}
	}
	interval := time.Minute
	if timed, ok := c.(interface{ KeepAliveInterval() time.Duration }); ok {
		interval = timed.KeepAliveInterval()
	}
	t := time.NewTicker(interval)
	return keepaliveTimer{ticks: t.C, cancel: t.Stop, request: periodic.KeepAlive, sentOnly: sentOnly}
}

func (k *keepaliveTimer) stop() {
	if k.cancel != nil {
		k.cancel()
	}
	*k = keepaliveTimer{}
}

func (k *keepaliveTimer) check(ctx context.Context, out io.Writer) error {
	start := time.Now()
	err := k.request(ctx)
	elapsed := time.Since(start).Milliseconds()
	diag.Printf(ctx, "keepalive elapsed_ms=%d result=%s", elapsed, diag.Result(err))
	if err == nil {
		if k.sentOnly {
			fmt.Fprintln(out, "VPN session keepalive sent")
		} else {
			fmt.Fprintln(out, "VPN session keepalive succeeded")
		}
	}
	return err
}

var macSessionState func() (locked, known bool)

type resumeState struct {
	lastCheck time.Time
	lastPoll  time.Time
	locked    bool
}

func (s *resumeState) due(now time.Time, locked, known bool) bool {
	unlocked := s.locked && known && !locked
	if known {
		s.locked = locked
	}
	// On macOS monotonic time can stop while sleeping. Compare wall clocks
	// for the wake event, but keep the regular heartbeat on monotonic time.
	woke := now.Unix()-s.lastPoll.Unix() > 5
	s.lastPoll = now
	if unlocked || woke && !s.locked || now.Sub(s.lastCheck) >= time.Minute {
		s.lastCheck = now
		return true
	}
	return false
}

func resumeTicks(read func() (bool, bool)) (<-chan time.Time, func()) {
	out := make(chan time.Time, 1)
	stop := make(chan struct{})
	go func() {
		locked, _ := read()
		now := time.Now()
		state := resumeState{lastCheck: now, lastPoll: now, locked: locked}
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				locked, known := read()
				now = time.Now()
				if state.due(now, locked, known) {
					select {
					case out <- now:
					default:
					}
				}
			}
		}
	}()
	return out, func() { close(stop) }
}
