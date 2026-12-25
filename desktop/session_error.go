package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
)

// Keep secondary errors and the full transport details in the session log.
func primaryError(err error) string {
	line, _, _ := strings.Cut(strings.TrimSpace(err.Error()), "\n")
	switch line {
	case "VPN rejected username/password authentication":
		return "网关拒绝了登录请求，请检查用户名和密码。"
	case "":
		return "请查看详细日志了解原因。"
	}
	// Keep the first error of a joined failure, even if cleanup also failed.
	if group, ok := err.(interface{ Unwrap() []error }); ok && len(group.Unwrap()) > 0 {
		return primaryError(group.Unwrap()[0])
	}
	if _, ok := errors.AsType[*net.OpError](err); ok {
		switch {
		case errors.Is(err, syscall.EADDRINUSE):
			return "本地端口已被占用，请更换监听端口。"
		case errors.Is(err, syscall.ECONNREFUSED):
			return "对方拒绝了连接，请检查服务器地址和端口。"
		case errors.Is(err, context.DeadlineExceeded):
			return "网络连接超时，请检查网络和服务器地址。"
		}
	}
	if chars := []rune(line); len(chars) > 160 {
		return string(chars[:160]) + "…"
	}
	return line
}

func (c *controller) closeSessionError(path string) {
	if w := c.errorWindows[path]; w != nil {
		w.Close()
		delete(c.errorWindows, path)
	}
}

// A tray connection can fail with no settings window mounted. Keep the first
// error visible if saving a changed password and the subsequent login both fail.
func (c *controller) showSessionError(path, title, message string) {
	if c.quitting || c.errorWindows[path] != nil {
		return
	}
	// Allow the full 160-character summary to wrap at the minimum width.
	height := core.Points(max(180, 160+20*min(7, len([]rune(message))/22)))
	var w *core.Window
	w = c.openWindow(desktop.WindowOptions{Title: "连接提示 · " + c.name(path), Width: 460, Height: height, Constraints: desktop.WindowConstraints{MinWidth: 380, MinHeight: height}}, func(cx *core.Scope) core.Node {
		cx.Cleanup(func() {
			if c.errorWindows[path] == w {
				delete(c.errorWindows, path)
			}
		})
		dismiss := func() { w.Close() }
		cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, dismiss)
		return box("flex-1 bg-background p-5 gap-4",
			box("flex-row gap-2 items-center", core.Icon{SVG: lucide.CircleAlert(), Class: "size-5 text-danger"}, text(title, "text-lg font-semibold")),
			core.Scroll{Class: "flex-1", Children: []core.Node{core.Text{Content: message, Class: "text-sm", Selectable: core.SelectableOn}}},
			box("flex-row gap-2 justify-end", button("显示详细日志", false, nil, func() { c.showLogs(path); dismiss() }), button("关闭", true, nil, dismiss)))
	})
	c.errorWindows[path] = w
}
