package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

func TestWindowHeaderByPlatform(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated desktop caption buttons")
	}
	for _, platform := range []core.OS{core.OSWindows, core.OSMacOS, core.OSLinux} {
		t.Run(string(platform), func(t *testing.T) {
			dir := t.TempDir()
			app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) },
				nsgotest.Storage(map[string]string{}),
				nsgotest.Environment(core.Environment{OS: platform, Idiom: core.IdiomDesktop}))
			caption := core.Edges{Top: ui.HeaderHeight, Right: 112}
			if platform == core.OSMacOS {
				caption.Left, caption.Right = 80, 0
			}
			app.SetWindowEnvironment(appName, func(e *core.Environment) { e.TitleBar = caption })
			w := app.Surface("title:" + appName)
			glass := w.Find("id:侧栏玻璃")
			panel := w.Find("id:sidebar-panel").Bounds()
			frame := glass.Bounds()
			if glass.Style.Glass != core.GlassRegular || frame.Origin.X != panel.Origin.X || frame.Size.Width != panel.Size.Width || frame.Origin.Y != shellInset || frame.Origin.Y+frame.Size.Height != panel.Origin.Y+panel.Size.Height {
				t.Fatalf("sidebar glass %v, panel %v", frame, panel)
			}
			light := w.Find("id:侧栏衬底").Style.Background
			app.SetWindowEnvironment(appName, func(e *core.Environment) { e.Dark = true })
			if w.Find("id:侧栏衬底").Style.Background == light {
				t.Fatal("sidebar did not follow dark mode")
			}
			if platform != core.OSWindows {
				if w.Exists("id:应用图标") || w.Exists("id:sidebar-header >> text:"+appName) || w.Exists("id:窗口按钮分隔线") {
					t.Fatal("unexpected Windows header")
				}
				w.Find("id:sidebar-footer >> text:" + appName + " " + currentVersion())
				if top := w.Find("id:content-header").Bounds().Origin.Y; top != 5 {
					t.Fatalf("lost the original header inset: %v", top)
				}
				return
			}

			w.Find("id:sidebar-footer >> " + currentVersion())
			for _, selector := range []string{"id:sidebar-header >> id:应用图标", "id:sidebar-header >> text:" + appName,
				"id:content-header >> text:连接概览", "id:content-header >> text:全部日志", "id:窗口按钮分隔线"} {
				b := w.Find(selector).Bounds()
				if center := b.Origin.Y + b.Size.Height/2; center != caption.Top/2 {
					t.Errorf("%s center = %v, want caption center %v", selector, center, caption.Top/2)
				}
			}
			app.SetWindowEnvironment(appName, func(e *core.Environment) { e.TitleBar = core.Edges{} })
			if w.Exists("id:窗口按钮分隔线") {
				t.Fatal("caption divider visible without window controls")
			}
		})
	}
}

func TestWindowsConnectionLayout(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated Windows title bar and window geometry")
	}
	dir := t.TempDir()
	name := strings.Repeat("杭州总部办公VPN测试", 3)
	path := filepath.Join(dir, name+".yaml")
	tunPath := filepath.Join(dir, "tunnel.yaml")
	const vpn = "vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\n"
	for file, network := range map[string]string{
		path:    "network: {mode: socks, socks_listen: '127.0.0.1:0'}\n",
		tunPath: "network: {mode: tun}\n",
	} {
		if err := os.WriteFile(file, []byte(vpn+network), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const addr = "127.0.0.1:51234"
	tunnel := client.TunnelInfo{
		Interface: "UnEasyConnect-12345-1",
		IP:        netip.MustParseAddr("192.168.123.123"),
		DNS:       []netip.Addr{netip.MustParseAddr("192.168.112.123"), netip.MustParseAddr("192.168.112.124")},
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c := start(cx, dir)
		done := make(chan struct{})
		close(done)
		c.sessions[path] = &connection{state: "已连接", listen: addr, cancel: func() {}, done: done}
		c.sessions[tunPath] = &connection{state: "已连接", tunnel: tunnel, connectedAt: cx.Now().Add(-time.Hour), cancel: func() {}, done: done}
		c.updateStatus()
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSWindows, Idiom: core.IdiomDesktop}))
	app.SetWindowEnvironment("UnEasyConnect", func(e *core.Environment) {
		e.TitleBar = core.Edges{Top: 48, Right: 112}
	})
	w := app.Surface("title:UnEasyConnect")
	right := func(b core.Bounds) core.Points { return b.Origin.X + b.Size.Width }
	for _, width := range []core.Points{1020, 940} {
		w.Resize(width, 550)
		nic := w.Find("text:" + tunnel.Interface).Bounds()
		ip := w.Find("text:" + tunnel.IP.String()).Bounds()
		first := w.Find("text:" + tunnel.DNS[0].String()).Bounds()
		second := w.Find("text:" + tunnel.DNS[1].String()).Bounds()
		clock := w.Find("text:在线时长").Bounds()
		if right(nic) > ip.Origin.X || right(ip) > first.Origin.X || right(first) > clock.Origin.X || right(second) > clock.Origin.X {
			t.Fatalf("overlapping tunnel details at width %v: %v %v %v %v %v", width, nic, ip, first, second, clock)
		}
		if width == 940 && second.Origin.Y < first.Origin.Y+first.Size.Height {
			t.Fatalf("expected DNS servers to wrap in the narrow window: %v %v", first, second)
		}
	}
	w.Press("id:sidebar-panel >> " + name)
	for _, width := range []core.Points{940, 1020, 1200} {
		w.Resize(width, 550)
		title := w.Find("id:content-header >> text:" + name).Bounds()
		status := w.Find("id:content-header >> text:已连接").Parent.Bounds()
		copyButton := w.Find("id:content-header >> text:" + addr + " · 复制").Bounds()
		if title.Size.Width < 60 || right(title) > status.Origin.X || right(status) > copyButton.Origin.X {
			t.Fatalf("clipped title or status at width %v: %v %v %v", width, title, status, copyButton)
		}
		disconnect := w.Find("id:content-header >> text:断开连接").Parent.Bounds()
		divider := w.Find("id:窗口按钮分隔线").Bounds()
		if right(disconnect) >= divider.Origin.X || right(divider) >= width-112 || disconnect.Origin.Y+disconnect.Size.Height/2 != ui.HeaderHeight/2 {
			t.Fatalf("misaligned editor actions at width %v: %v %v", width, disconnect, divider)
		}
	}
	w.Find("id:content-header >> text:EasyConnect · SOCKS5")
}

func TestInodeEditorLayout(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated desktop layout")
	}
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSWindows, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:" + appName)
	w.Press("id:添加配置")
	w.Type("id:配置名称", "demo")
	w.Press("iNode")
	w.Press("确定")
	w.Find("id:客户端密钥")
	if w.Exists("检测网关") {
		t.Fatal("iNode 不支持网关检测")
	}
	w.Press("出站方式")
	w.Find("text:iNode 需要通过 UDP 敲门")
	if w.Exists("text:SSH 隧道") {
		t.Fatal("直连配置不应提供 SSH 选项")
	}
	w.Press("VPN 网关")
	w.Press("EasyConnect")
	w.Find("检测网关")
}

func TestEditorNavigationFeedback(t *testing.T) {
	if nsgotest.Target() != "" {
		testEditorNavigation(t)
		return
	}
	for _, ratio := range []float32{1, 1.25, 1.5, 2} {
		t.Run(fmt.Sprintf("%gx", ratio), func(t *testing.T) {
			testEditorNavigation(t, nsgotest.Environment(core.Environment{
				OS: core.OSWindows, Idiom: core.IdiomDesktop, PixelRatio: ratio,
				Dark: ratio >= 1.5, ReduceMotion: ratio == 2,
			}))
		})
	}
}

func testEditorNavigation(t *testing.T, opts ...nsgotest.Option) {
	t.Helper()
	dir := t.TempDir()
	opts = append(opts, nsgotest.Storage(map[string]string{}))
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, opts...)
	w := app.Surface("title:" + appName)
	w.Press("id:添加配置")
	w.Type("id:配置名称", "Demo")
	w.Press("确定")
	w.Type("id:网关地址", "https://vpn.example.com")
	const local = "id:导航-本机接入"
	const gateway = "id:导航-VPN 网关"
	if nsgotest.Target() != "" {
		w.Press(local)
		w.Press(gateway)
		w.Find("id:网关地址")
		w.Screenshot("editor-navigation")
		return
	}
	w.Resize(940, 550)
	w.Hover(gateway)
	app.Advance(150 * time.Millisecond)
	before := w.Find(local).Bounds()
	rest := w.Find(local).Style.Background
	w.Hover(local)
	app.Advance(150 * time.Millisecond)
	if w.Find(local).Bounds() != before || before.Origin.X+before.Size.Width > w.Find("id:导航-域名解析").Bounds().Origin.X {
		t.Fatal("hover changed navigation geometry or caused overlap")
	}
	hover := w.Find(local).Style.Background
	w.PressDown(local)
	app.Advance(150 * time.Millisecond)
	if hover == rest || hover == w.Find(local).Style.Background {
		t.Fatalf("feedback: rest=%v hover=%v press=%v", rest, hover, w.Find(local).Style.Background)
	}
	w.PressUp(local)
	w.Press(local)
	w.HoverOut()
	app.Advance(150 * time.Millisecond)
	if w.Exists("id:网关地址") || w.Find(local).Style.Background == w.Find(gateway).Style.Background {
		t.Fatal("local tab did not take selection")
	}
	w.Press(gateway)
	w.HoverOut()
	app.Advance(150 * time.Millisecond)
	w.Find("id:网关地址")
	if w.Find(gateway).Style.Background == w.Find(local).Style.Background {
		t.Fatal("gateway tab did not recover selection")
	}
}
