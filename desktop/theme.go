package main

import (
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
)

const (
	groupRadius   core.Points = 14
	sidebarWidth  core.Points = 240
	sidebarRadius core.Points = 20
	shellInset    core.Points = 5 // SidebarShellInset 的外边距，玻璃层与侧栏使用同一坐标系。
	titleSize     core.Points = 18
	bodySize      core.Points = 13
	captionSize   core.Points = 12
)

// 保留 NSGo 按系统强调色生成的按钮前景、焦点和选区配色。
func appTheme(system *core.Theme) *core.Theme {
	t := system.Clone()

	t.Radius = 10
	t.Light.Background = core.RGB(0xffffff)
	t.Light.Surface = core.RGB(0xffffff)
	t.Light.SurfaceHover = core.RGBA(0x0f172a, 0.055)
	t.Light.SurfacePressed = core.RGBA(0x0f172a, 0.10)
	t.Light.Border = core.RGBA(0x0f172a, 0.11)
	t.Light.Text = core.RGB(0x1d2027)
	t.Light.TextMuted = core.RGB(0x535d6c)
	t.Light.Success = core.RGB(0x059669)
	t.Light.Warning = core.RGB(0xd97706)
	t.Light.Danger = core.RGB(0xc43d48)
	t.Light.Scrollbar = core.RGBA(0x0f172a, 0.24)
	for name, col := range map[string]core.Color{
		"inset":       core.RGB(0xf3f5f9),
		"raised":      core.RGB(0xffffff),
		"field":       core.RGB(0xffffff),
		"fieldBorder": core.RGBA(0x0f172a, 0.14),
		"line":        core.RGBA(0x0f172a, 0.075),
		"faint":       core.RGB(0x667283),
		"light":       core.RGB(0x1d2027),
		"onLight":     core.RGB(0xffffff),
		"track":       core.RGBA(0x0f172a, 0.20),
		"knob":        core.RGB(0xffffff),
		"code":        core.RGB(0x1d2027),
		"info":        core.RGB(0x0891b2),
		"down":        core.RGB(0xc43d48),
	} {
		t.Light.SetColor(name, col)
	}

	t.Dark.Background = core.RGB(0x202126)
	t.Dark.Surface = core.RGB(0x2a2b31)
	t.Dark.SurfaceHover = core.RGBA(0xffffff, 0.06)
	t.Dark.SurfacePressed = core.RGBA(0xffffff, 0.10)
	t.Dark.Border = core.RGBA(0xffffff, 0.10)
	t.Dark.Text = core.RGB(0xeceef2)
	t.Dark.TextMuted = core.RGB(0xabb4c2)
	t.Dark.Success = core.RGB(0x34d399)
	t.Dark.Warning = core.RGB(0xfbbf24)
	t.Dark.Danger = core.RGB(0xf2848c)
	t.Dark.Scrollbar = core.RGBA(0xffffff, 0.28)
	for name, col := range map[string]core.Color{
		"inset":       core.RGB(0x1c1e22),
		"raised":      core.RGB(0x33363d),
		"field":       core.RGB(0x1c1e22),
		"fieldBorder": core.RGBA(0xffffff, 0.14),
		"line":        core.RGBA(0xffffff, 0.07),
		"faint":       core.RGB(0x959fae),
		"light":       core.RGB(0xeceef2),
		"onLight":     core.RGB(0x18191c),
		"track":       core.RGBA(0xffffff, 0.24),
		"knob":        core.RGB(0xf5f5f5),
		"code":        core.RGB(0xeceef2),
		"info":        core.RGB(0x64d2ff),
		"down":        core.RGB(0xf2848c),
	} {
		t.Dark.SetColor(name, col)
	}
	return t
}

// 窗口材质取决于系统合成能力，缺少材质时使用不透明底色保证对比度。
func windowChrome(cx *core.Scope, caption bool) core.Style {
	// 两个面板之间的留白共享窗口底色，限制系统壁纸对边缘明度的影响。
	base := ui.ColorsOf(cx).Inset()
	if desktop.ShowsMaterial(cx) {
		opacity := float32(0.88)
		if cx.Dark() {
			opacity = 0.96
		}
		base = ui.Alpha(base, opacity)
	}
	st := core.Style{Background: base}
	if caption {
		st.Margin.Top = -shellInset
	}
	return st
}

// 玻璃层位于 SidebarShell 的内容和拖动区域下方，不拦截侧栏输入。
func sidebarBackdrop(cx *core.Scope, caption func() bool) []core.Node {
	return []core.Node{
		core.View{
			TestID: "侧栏玻璃",
			Style: core.Style{
				Position: core.Absolute, Left: core.Pt(shellInset), Bottom: core.Pt(shellInset), Width: core.Pt(sidebarWidth),
				CornerRadius: sidebarRadius, BorderCurve: core.BorderCurveContinuous,
				GlassEffect: core.GlassRegular, BackdropFilters: []core.Filter{core.Blur(24)},
				Shadows: []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 5, Color: core.RGBA(0x000000, 0.045)}},
			},
			StyleFunc: func() core.Style {
				top := shellInset
				if caption() {
					top += shellInset
				}
				return core.Style{Top: core.Pt(top)}
			},
			// 玻璃着色器会重新映射背景亮度，文字衬底需在玻璃合成之后绘制。
			Children: []core.Node{core.View{
				TestID: "侧栏衬底",
				Style:  core.Style{FlexGrow: 1, CornerRadius: sidebarRadius, BorderCurve: core.BorderCurveContinuous, BorderWidth: 1},
				StyleFunc: func() core.Style {
					if cx.Dark() {
						return core.Style{Background: core.RGBA(0x16181e, 0.84), BorderColor: core.RGBA(0xffffff, 0.10)}
					}
					return core.Style{Background: core.RGBA(0xffffff, 0.81), BorderColor: core.RGBA(0xffffff, 0.60)}
				},
			}},
		},
	}
}

// 配置表单、连接列表与证书明细使用相同的分组边界。
func groupSurface(cx *core.Scope) func() core.Style {
	colors := ui.ColorsOf(cx)
	return func() core.Style {
		return core.Style{
			Background: colors.Surface(), CornerRadius: groupRadius, BorderCurve: core.BorderCurveContinuous,
			BorderWidth: 1, BorderColor: colors.Border(), Shadows: cardShadow(cx),
		}
	}
}

func connectionButtonStyle() core.Style {
	return core.Style{MinWidth: core.Pt(82), Height: core.Pt(32), CornerRadius: ui.RadiusFull}
}

// 导航只过渡底色，焦点和内容切换立即生效。
func navigationTransition(cx *core.Scope) core.Transition {
	if cx.Env().ReduceMotion() {
		return core.Transition{}
	}
	return core.Transition{Duration: 120 * time.Millisecond, Easing: core.EaseOut, Properties: core.TransitionBackground}
}
