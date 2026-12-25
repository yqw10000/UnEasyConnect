package main

import (
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestMacWindowLifecycle(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated macOS environment")
	}
	dir := t.TempDir()
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	check := func(want int) {
		t.Helper()
		if c.openWindows != want {
			t.Fatalf("open windows = %d, want %d", c.openWindows, want)
		}
	}
	open := func() {
		app.ClickTray("index:0", core.MouseButtonLeft)
		if len(app.PopupMenu) != 0 {
			t.Fatal("left click opened a menu")
		}
		app.Surface("title:UnEasyConnect").Find("text:全部日志")
	}
	closeWithCommandW := func(title string) {
		t.Helper()
		window := app.Surface("title:" + title)
		window.Key("meta+w")
		requests := window.Window()
		if len(requests) == 0 || requests[len(requests)-1].Action != nsgotest.WindowClose {
			t.Fatalf("Command+W did not request closing %s: %v", title, requests)
		}
		// The simulator records performClose; supply the native close event.
		window.Close()
	}
	check(1)
	open()
	check(1)
	app.Surface("title:UnEasyConnect").Press("全部日志")
	check(2)
	closeWithCommandW("会话日志")
	check(1)
	closeWithCommandW("UnEasyConnect")
	check(0)
	open()
	check(1)
	app.Surface("title:UnEasyConnect").Close()
	check(0)
	app.ClickTray("index:0", core.MouseButtonRight)
	check(0)
	if items := app.PopupMenu; len(items) != 4 || items[0].Label != "显示主窗口" || items[1].Label != "检查更新" || items[2].Label != "关于 UnEasyConnect" || items[3].Label != "退出" {
		t.Fatalf("unexpected tray menu: %+v", items)
	}
	app.ChoosePopup("关于 UnEasyConnect")
	check(1)
	closeWithCommandW(aboutTitle)
	check(0)
	labels := make(map[core.MenuRole]string)
	for _, item := range app.Menu[0].Items {
		labels[item.Role] = item.Label
	}
	if labels[core.MenuHide] != "Hide UnEasyConnect" || labels[core.MenuQuit] != "Quit UnEasyConnect" {
		t.Fatalf("unexpected application menu labels: %v", labels)
	}
	app.ChooseMenu("UnEasyConnect", "About UnEasyConnect")
	check(1)
	app.ClickTray("index:0", core.MouseButtonRight)
	app.ChoosePopup("关于 UnEasyConnect")
	check(1)
	closeWithCommandW(aboutTitle)
	check(0)
	app.ClickTray("index:0", core.MouseButtonRight)
	app.ChoosePopup("显示主窗口")
	check(1)
	app.Surface("title:UnEasyConnect").Find("text:全部日志")
	app.ClickTray("index:0", core.MouseButtonRight)
	app.ChoosePopup("退出")
	if app.Quits != 1 {
		t.Fatalf("quit requests = %d", app.Quits)
	}
}
