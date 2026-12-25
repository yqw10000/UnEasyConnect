package main

import "github.com/nsgo-dev/nsgo/core"

// uiText builds a single-style text node whose color tracks c across theme changes.
func uiText(content string, size core.Points, weight core.FontWeight, c func() core.Color) core.Text {
	return core.Text{
		Content:   content,
		Style:     core.Style{FontSize: size, FontWeight: weight},
		StyleFunc: func() core.Style { return core.Style{Color: c()} },
	}
}

// uiTabular enables tabular (fixed-width) numerals on t for dynamically updating values.
func uiTabular(t core.Text) core.Text {
	t.Style.FontVariant = core.FontTabularNums
	return t
}

// uiColored returns a StyleFunc setting foreground text or icon color from c.
func uiColored(c func() core.Color) func() core.Style {
	return func() core.Style { return core.Style{Color: c()} }
}

// uiFilled returns a StyleFunc setting view background color from c.
func uiFilled(c func() core.Color) func() core.Style {
	return func() core.Style { return core.Style{Background: c()} }
}

// uiIcon builds a square SVG icon node of size points whose tint tracks tint.
func uiIcon(svg func() *core.SVG, size core.Points, tint func() core.Color) core.Node {
	i := core.Icon{
		Style:     core.Style{Width: core.Pt(size), Height: core.Pt(size)},
		StyleFunc: func() core.Style { return core.Style{Color: tint()} },
	}
	if svg != nil {
		i.SVG = svg()
	}
	return i
}
