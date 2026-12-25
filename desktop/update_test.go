package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func releaseJSON(system, arch, ext string) string {
	return fmt.Sprintf(`{"tag_name":"v0.10.0","assets":[{"name":"uneasyconnect-desktop_v0.10.0_%s_%s.%s","size":3,"digest":"sha256:%x"}]}`, system, arch, ext, sha256.Sum256([]byte("abc")))
}

func TestStableUpdate(t *testing.T) {
	for _, tag := range []string{"v0.11.0-beta.1", "v1.1", "v2.0.0+build", "v1.0.0/../file", ""} {
		if _, err := (githubRelease{Tag: tag}).newer("v0.9.0", "linux", "arm64"); err == nil {
			t.Fatal(tag)
		}
	}
	for _, r := range []githubRelease{{Tag: "v1.0.0", Draft: true}, {Tag: "v1.0.0", Prerelease: true}} {
		if _, err := r.newer("v0.9.0", "linux", "arm64"); err == nil {
			t.Fatal(r)
		}
	}
	for system, ext := range map[string]string{"darwin": "dmg", "linux": "tar.gz", "windows": "zip"} {
		var r githubRelease
		if err := json.Unmarshal([]byte(releaseJSON(system, "arm64", ext)), &r); err != nil {
			t.Fatal(err)
		}
		for _, current := range []string{"v0.10.0", "v0.11.0"} {
			if p, err := r.newer(current, system, "arm64"); err != nil || p.tag != "" {
				t.Fatal(p, err)
			}
		}
		for _, current := range []string{"v0.9.0", "v0.10.0-rc.1"} {
			p, err := r.newer(current, system, "arm64")
			if err != nil || p.name == "" || p.tag != r.Tag {
				t.Fatal(p, err)
			}
			for _, body := range []string{"abc", "abcd", "ab", "bad"} {
				if err := p.verifyAndCopy(io.Discard, strings.NewReader(body)); (err == nil) != (body == "abc") {
					t.Fatal(body, err)
				}
			}
		}
		if p, _ := r.newer("v0.9.0", system, "amd64"); p.name != "" || p.tag == "" {
			t.Fatal(p)
		}
		r.Assets[0].Digest = ""
		if p, _ := r.newer("v0.9.0", system, "arm64"); p.name != "" || p.tag == "" {
			t.Fatal(p)
		}
	}
}

type updateTransport func(*http.Request) (*http.Response, error)

func (fn updateTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestUpdateSidebar(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated desktop")
	}
	old, client := releaseVersion, updateClient
	defer func() { releaseVersion, updateClient = old, client }()
	releaseVersion = "v0.9.0"
	responses := make(chan string, 4)
	responses <- `{"tag_name":"v0.9.0"}`
	responses <- `{"tag_name":"v0.9.0"}`
	responses <- releaseJSON(runtime.GOOS, runtime.GOARCH, map[string]string{"darwin": "dmg", "linux": "tar.gz", "windows": "zip"}[runtime.GOOS])
	updateClient = &http.Client{Transport: updateTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != latestURL {
			return nil, fmt.Errorf("unexpected request")
		}
		select {
		case body := <-responses:
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		default:
			return nil, fmt.Errorf("extra request")
		}
	})}
	dir := t.TempDir()
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir); c.watchUpdates() }, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.WaitUntil(time.Second, func() bool { return !c.updates.GetUntracked().checking })
	w.Find("text:UnEasyConnect v0.9.0")
	if w.Exists("下载更新") || w.Exists("text:检查更新") {
		t.Fatal("unexpected update controls")
	}
	w.Close()
	check := func() *nsgotest.Surface {
		app.ClickTray("index:0", core.MouseButtonRight)
		app.ChoosePopup("检查更新")
		return app.Surface("title:检查更新")
	}
	result := check()
	result.WaitFor("text:已是最新版", time.Second)
	result.Close()
	app.Clock.Advance(12 * time.Hour)
	app.ClickTray("index:0", core.MouseButtonLeft)
	w = app.Surface("title:UnEasyConnect")
	w.WaitFor("下载更新", time.Second)
	w.Find("text:UnEasyConnect v0.9.0")
	w.Press("下载更新")
	result = app.Surface("title:检查更新")
	result.Find("text:发现新版本 v0.10.0")
	result.Find("text:下载并安装")
	result.Close()
	result = check()
	result.WaitFor("text:检查失败，请检查网络后重试", time.Second)
	w.Find("下载更新")
	responses <- `{"tag_name":"v0.9.0"}`
	result.Press("重试")
	result.WaitFor("text:已是最新版", time.Second)
	w.WaitForGone("下载更新", time.Second)
	result.Close()

	// A different tag per action catches shortcuts that only show the previous result.
	checkFrom := func(tag string, action func()) {
		t.Helper()
		responses <- fmt.Sprintf(`{"tag_name":%q}`, tag)
		action()
		window := app.Surface("title:检查更新")
		window.WaitFor("text:发现新版本 "+tag, time.Second)
		window.Close()
	}
	checkFrom("v0.10.1", func() {
		w.Press("id:更多操作")
		app.ChoosePopup("检查更新")
	})
	checkFrom("v0.10.2", func() {
		w.Press("id:更多操作")
		app.ChoosePopup("关于 UnEasyConnect")
		app.Surface("title:关于 UnEasyConnect").Press("检查更新")
	})
	checkFrom("v0.10.3", func() { app.ChooseMenu("UnEasyConnect", "检查更新") })
}

func TestUnpackExecutable(t *testing.T) {
	for _, name := range []string{"UnEasyConnect", "UnEasyConnect.exe", "../UnEasyConnect", "../UnEasyConnect.exe"} {
		var data, out bytes.Buffer
		path := filepath.Join(t.TempDir(), "update")
		if strings.HasSuffix(name, ".exe") {
			path += ".zip"
			z := zip.NewWriter(&data)
			f, _ := z.Create(name)
			io.WriteString(f, "binary")
			z.Close()
		} else {
			gz := gzip.NewWriter(&data)
			tr := tar.NewWriter(gz)
			tr.WriteHeader(&tar.Header{Name: name, Size: 6, Mode: 0755})
			io.WriteString(tr, "binary")
			tr.Close()
			gz.Close()
		}
		if err := os.WriteFile(path, data.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		err := unpackExecutable(path, &out)
		if strings.HasPrefix(name, "..") {
			if err == nil || out.Len() != 0 {
				t.Fatal(name)
			}
		} else if err != nil || out.String() != "binary" {
			t.Fatal(name, err)
		}
	}
}

func TestReplaceRunningExecutable(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "UnEasyConnect.exe")
	staging, err := os.MkdirTemp(dir, ".UnEasyConnect-*")
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(staging, "UnEasyConnect.exe")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0755); err != nil {
			t.Fatal(err)
		}
	}
	check := func(path, want string) {
		t.Helper()
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Fatalf("%s: got %q, %v", path, data, err)
		}
	}
	write(exe, "old")
	write(exe+".update-backup", "unrelated")
	if err := replaceRunningExecutable(exe, next); err == nil {
		t.Fatal("missing replacement succeeded")
	}
	check(exe, "old")
	write(next, "new")
	if err := replaceRunningExecutable(exe, next); err != nil {
		t.Fatal(err)
	}
	check(exe, "new")
	check(exe+".update-backup", "unrelated")
}

func TestUpdateRestart(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated desktop")
	}
	dir := t.TempDir()
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	c.finishUpdate(io.ErrUnexpectedEOF)
	if app.Quits != 0 || c.updates.GetUntracked().message == "" {
		t.Fatal("failed installation should show an error and keep running")
	}
	c.finishUpdate(nil)
	app.WaitUntil(time.Second, func() bool { return app.Restarts == 1 })
}
