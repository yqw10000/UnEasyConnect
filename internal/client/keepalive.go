package client

import (
	"fmt"
	"io"
	"time"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/inode"
)

func reportKeepAlive(out io.Writer, c vpnClient) {
	// iNode 的应答由隧道读循环异步接收，写入成功仅代表心跳已发送。
	if _, ok := c.(*inode.Client); ok {
		fmt.Fprintln(out, "VPN session keepalive sent")
		return
	}
	fmt.Fprintln(out, "VPN session keepalive succeeded")
}

// 心跳由公共会话循环调度，系统唤醒后的检查也在此执行。
func keepaliveTicks(c vpnClient) (<-chan time.Time, func()) {
	if _, ok := c.(*atrust.Client); ok && macSessionState != nil {
		return resumeTicks(macSessionState)
	}
	interval := time.Minute
	if timed, ok := c.(interface{ KeepAliveInterval() time.Duration }); ok {
		interval = timed.KeepAliveInterval()
	}
	t := time.NewTicker(interval)
	return t.C, t.Stop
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
