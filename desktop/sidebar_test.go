package main

import (
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestSidebarSearchEscape(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated desktop platforms")
	}
	for _, platform := range []core.OS{core.OSWindows, core.OSLinux, core.OSMacOS} {
		t.Run(string(platform), func(t *testing.T) {
			dir := t.TempDir()
			app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) },
				nsgotest.Storage(map[string]string{}),
				nsgotest.Environment(core.Environment{OS: platform, Idiom: core.IdiomDesktop}))
			w := app.Surface("title:UnEasyConnect")
			w.Press("id:切换搜索")
			w.Type("id:搜索配置", "missing")
			w.Find("text:没有匹配的配置")
			w.Press("id:添加配置")
			w.Key("escape")
			if w.Exists("id:配置名称") || !w.Exists("text:没有匹配的配置") {
				t.Fatal("Escape in a dialog should leave the search intact")
			}
			w.Focus("id:搜索配置")
			w.Key("escape")
			if w.Exists("id:搜索配置") || w.Exists("text:没有匹配的配置") {
				t.Fatal("Escape in the search field did not close the filter")
			}
			w.Press("id:切换搜索")
			if got := w.Find("id:搜索配置").Text; got != "" {
				t.Fatalf("search reopened with stale query %q", got)
			}
		})
	}
}

func TestSidebarQuitWithoutWindowsTray(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated Windows tray")
	}
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) },
		nsgotest.Storage(map[string]string{}),
		nsgotest.Environment(core.Environment{OS: core.OSWindows, Idiom: core.IdiomDesktop}))
	app.SetTrayVisible("index:0", false)
	app.Surface("title:UnEasyConnect").Press("id:更多操作")
	app.ChoosePopup("退出应用")
	if app.Quits != 1 {
		t.Fatalf("quit requests = %d, want 1", app.Quits)
	}
}
