package main

import (
	"fmt"
	"image"
	"image/color"
	"io"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"gioui.org/f32"
	"gioui.org/font"
	"gioui.org/io/clipboard"
	"gioui.org/io/event"
	"gioui.org/io/pointer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"github.com/YUNGSLXRD/fnport/windows/internal/fakes"
	"github.com/YUNGSLXRD/fnport/windows/internal/fonts"
	"github.com/YUNGSLXRD/fnport/windows/internal/geo"
	"github.com/YUNGSLXRD/fnport/windows/internal/icon"
	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
)

// What the window draws. The window itself (gui_windows.go) exists only while open; this part
// draws a frame from the controller's state and does nothing between frames.

type (
	C = layout.Context
	D = layout.Dimensions
)

// The two themes. The package variables below hold the current one; only the window's
// goroutine draws, so switching them between frames is safe.
type palette struct {
	dark                                                    bool
	bg, side, card, field, line, hover, title               color.NRGBA
	text, muted, gray, green, greenBg, yellow, red, onGreen color.NRGBA
	btnHover, primaryHover, ringHover                       color.NRGBA
}

var (
	darkPalette = palette{dark: true,
		bg: rgb(0x111113), side: rgb(0x18181b), card: rgb(0x1d1d21), field: rgb(0x121214), line: rgb(0x2c2c33),
		hover: rgb(0x222227), title: rgb(0x26262b),
		text: rgb(0xececf0), muted: rgb(0x9a9aa4), gray: rgb(0x5a5a64), green: rgb(0x22c55e),
		greenBg: color.NRGBA{0x22, 0xc5, 0x5e, 0x24}, yellow: rgb(0xeab308), red: rgb(0xef4444), onGreen: rgb(0x0c0c0d),
		btnHover: rgb(0x3a3a42), primaryHover: rgb(0x16a34a), ringHover: rgb(0x2f6b45)}
	lightPalette = palette{
		bg: rgb(0xf4f4f6), side: rgb(0xe9e9ee), card: rgb(0xffffff), field: rgb(0xf4f4f6), line: rgb(0xdcdce3),
		hover: rgb(0xdedee5), title: rgb(0xdfdfe6),
		text: rgb(0x18181b), muted: rgb(0x66666f), gray: rgb(0xa1a1aa), green: rgb(0x16a34a),
		greenBg: color.NRGBA{0x16, 0xa3, 0x4a, 0x1c}, yellow: rgb(0xca8a04), red: rgb(0xdc2626), onGreen: rgb(0xffffff),
		btnHover: rgb(0xcfcfd8), primaryHover: rgb(0x15803d), ringHover: rgb(0x86c79d)}
)

var (
	colBg, colSide, colCard, colField, colLine, colHover, colTitle      color.NRGBA
	colText, colMuted, colGray, colGreen, colGreenBg, colYellow, colRed color.NRGBA
	colOnGreen, colBtnHover, colPrimaryHover, colRingHover              color.NRGBA
	themeDark                                                           bool
)

func usePalette(p palette) {
	colBg, colSide, colCard, colField, colLine, colHover, colTitle = p.bg, p.side, p.card, p.field, p.line, p.hover, p.title
	colText, colMuted, colGray, colGreen, colGreenBg, colYellow, colRed = p.text, p.muted, p.gray, p.green, p.greenBg, p.yellow, p.red
	colOnGreen, colBtnHover, colPrimaryHover, colRingHover = p.onGreen, p.btnHover, p.primaryHover, p.ringHover
	themeDark = p.dark
}

func init() { usePalette(darkPalette) }

// systemLight: whether Windows apps use the light theme (set by gui_windows.go)
var systemLight = func() bool { return false }

func rgb(v uint32) color.NRGBA {
	return color.NRGBA{R: uint8(v >> 16), G: uint8(v >> 8), B: uint8(v), A: 0xff}
}

type tab int

const (
	tabMain tab = iota
	tabSummary
	tabLog
	tabWarp
	tabSettings
)

var tabNames = []string{"Главная", "Сводка", "Журнал", "Подключения", "Настройки"}

type view struct {
	switches    map[*widget.Bool]*switchMotion
	connections connectionView
	ctl         *controller
	ping        *pinger
	check       *checker
	open        func(path string) // opens a file or folder in Windows
	pickAWGFile func() (string, error)
	onQuit      func()

	onTheme func(dark bool) // the window repaints its title bar

	th                  *material.Theme
	logo                paint.ImageOp
	tab                 tab
	prevTab             tab
	tabSince            time.Time
	tabs                [5]widget.Clickable
	navItemH            int
	animating           bool // a transition is running: ask for the next frame
	dark                bool
	themed              bool
	sysLight            bool
	sysChecked          time.Time
	ringAnim            colorAnim
	glyphAnim           colorAnim
	fillAnim            colorAnim
	titleAnim           colorAnim
	pingNow             widget.Clickable
	connProbe           widget.Clickable
	autoPingConnections bool
	copyReport          widget.Clickable
	saveZIP             widget.Clickable
	zipDone             chan zipResult
	zipError            bool
	openIssue           widget.Clickable
	reportMsg           string
	reportDone          chan string
	scrolls             map[*widget.List]*smoothScroll
	theme               widget.Enum

	power      widget.Clickable
	flowList   widget.List
	regionList widget.List
	mainList   widget.List
	logs       widget.List
	openLog    widget.Clickable
	openUpdate widget.Clickable

	// settings: a draft edited here, applied with "Save"
	page        widget.List
	draftFor    uint64 // changes counter when the draft was taken; 0 = take it again
	adapter     widget.Enum
	fake        widget.Enum
	ttl         int
	ttlMinus    widget.Clickable
	ttlPlus     widget.Clickable
	routes      widget.Editor
	ports       widget.Editor
	batch       widget.Editor
	rounds      widget.Editor
	budget      widget.Editor
	passthru    widget.Bool
	warpPage    widget.List
	warpSpeed   widget.Clickable
	warpReg     widget.Clickable
	save        widget.Clickable
	reset       widget.Clickable
	openFakes   widget.Clickable
	licenses    widget.Clickable
	runCheck    widget.Clickable
	applyCheck  widget.Clickable
	checkDone   chan error // completion delivered back to the UI thread
	checkMsg    string
	checkErr    bool
	adapters    []wnet.IfaceInfo
	autoAdapter string // resolved when the settings draft is loaded, not while drawing
	fakeFiles   []fakes.File
	saveMsg     string
	saveErr     bool
}

func newView(ctl *controller, ping *pinger, check *checker, open func(string), onQuit func()) *view {
	th := material.NewTheme()
	th.Shaper = text.NewShaper(text.NoSystemFonts(), text.WithCollection(fonts.Collection()))
	th.Face = fonts.UI
	th.TextSize = unit.Sp(14)
	v := &view{ctl: ctl, ping: ping, check: check, open: open, onQuit: onQuit, th: th}
	v.logo = paint.NewImageOp(icon.Draw(96, icon.None))
	v.flowList.Axis = layout.Vertical
	v.regionList.Axis = layout.Vertical
	v.mainList.Axis = layout.Vertical
	v.logs.Axis = layout.Vertical
	v.warpPage.Axis = layout.Vertical
	v.page.Axis = layout.Vertical
	v.ports.SingleLine = true
	for _, e := range []*widget.Editor{&v.batch, &v.rounds, &v.budget} {
		e.SingleLine, e.Filter = true, "0123456789"
	}
	checkUpdateOnce()
	return v
}

// ---- small helpers

func fill(gtx C, c color.NRGBA, r int) D {
	sz := gtx.Constraints.Min
	paint.FillShape(gtx.Ops, c, clip.UniformRRect(image.Rectangle{Max: sz}, r).Op(gtx.Ops))
	return D{Size: sz}
}

func (v *view) card(gtx C, w layout.Widget) D {
	gtx.Constraints.Min.X = gtx.Constraints.Max.X
	return layout.Background{}.Layout(gtx,
		func(gtx C) D { return fill(gtx, colCard, gtx.Dp(12)) },
		func(gtx C) D { return layout.UniformInset(unit.Dp(18)).Layout(gtx, w) })
}

func (v *view) label(size float32, c color.NRGBA, s string) material.LabelStyle {
	l := material.Label(v.th, unit.Sp(size), s)
	l.Color = c
	return l
}

func bold(l material.LabelStyle) material.LabelStyle {
	l.Font.Weight = font.Bold
	return l
}

func mono(l material.LabelStyle) material.LabelStyle {
	l.Font.Typeface = fonts.Mono
	return l
}

func dot(gtx C, c color.NRGBA, d unit.Dp) D {
	s := gtx.Dp(d)
	paint.FillShape(gtx.Ops, c, clip.Ellipse{Max: image.Pt(s, s)}.Op(gtx.Ops))
	return D{Size: image.Pt(s, s)}
}

func vspace(dp unit.Dp) layout.FlexChild { return layout.Rigid(layout.Spacer{Height: dp}.Layout) }
func hspace(dp unit.Dp) layout.FlexChild { return layout.Rigid(layout.Spacer{Width: dp}.Layout) }

// button: a rounded button; primary is filled green
func (v *view) button(gtx C, c *widget.Clickable, s string, primary, enabled bool) D {
	bg, fg := colLine, colText
	if primary {
		bg, fg = colGreen, colOnGreen
	}
	if !enabled {
		gtx = gtx.Disabled()
		bg, fg = colLine, colGray
	} else if c.Hovered() {
		if primary {
			bg = colPrimaryHover
		} else {
			bg = colBtnHover
		}
	}
	return c.Layout(gtx, func(gtx C) D {
		return layout.Background{}.Layout(gtx,
			func(gtx C) D { return fill(gtx, bg, gtx.Dp(8)) },
			func(gtx C) D {
				return layout.Inset{Top: 8, Bottom: 8, Left: 16, Right: 16}.Layout(gtx, bold(v.label(14, fg, s)).Layout)
			})
	})
}

// ---- vector icons in a 24x24 box, drawn as strokes

type glyph int

const (
	glyphHome glyph = iota
	glyphList
	glyphLog
	glyphGear
	glyphPower
	glyphCloud
)

func drawGlyph(gtx C, g glyph, c color.NRGBA, size unit.Dp, width float32) D {
	px := float32(gtx.Dp(size))
	k := px / 24
	var p clip.Path
	p.Begin(gtx.Ops)
	pt := func(x, y float32) f32.Point { return f32.Pt(x*k, y*k) }
	line := func(pts ...[2]float32) {
		p.MoveTo(pt(pts[0][0], pts[0][1]))
		for _, q := range pts[1:] {
			p.LineTo(pt(q[0], q[1]))
		}
	}
	arc := func(cx, cy, r, from, to float32) {
		const steps = 28
		for i := 0; i <= steps; i++ {
			a := float64(from + (to-from)*float32(i)/steps)
			x, y := cx+r*float32(math.Sin(a)), cy-r*float32(math.Cos(a))
			if i == 0 {
				p.MoveTo(pt(x, y))
			} else {
				p.LineTo(pt(x, y))
			}
		}
	}
	switch g {
	case glyphHome:
		line([2]float32{3, 11.5}, [2]float32{12, 3.5}, [2]float32{21, 11.5})
		line([2]float32{5.5, 10}, [2]float32{5.5, 20.5}, [2]float32{18.5, 20.5}, [2]float32{18.5, 10})
		line([2]float32{10, 20.5}, [2]float32{10, 15}, [2]float32{14, 15}, [2]float32{14, 20.5})
	case glyphList:
		for _, y := range []float32{6, 12, 18} {
			line([2]float32{9, y}, [2]float32{21, y})
			arc(4.5, y, 0.9, 0, 2*math.Pi)
		}
	case glyphLog:
		line([2]float32{6, 3}, [2]float32{14, 3}, [2]float32{19, 8}, [2]float32{19, 21}, [2]float32{6, 21}, [2]float32{6, 3})
		line([2]float32{14, 3}, [2]float32{14, 8}, [2]float32{19, 8})
		for _, y := range []float32{12, 16} {
			line([2]float32{9, y}, [2]float32{16, y})
		}
	case glyphGear:
		arc(12, 12, 3, 0, 2*math.Pi)
		arc(12, 12, 7, 0, 2*math.Pi)
		for i := 0; i < 8; i++ {
			a := float64(i) * math.Pi / 4
			s, cs := float32(math.Sin(a)), float32(math.Cos(a))
			line([2]float32{12 + 7*s, 12 - 7*cs}, [2]float32{12 + 10*s, 12 - 10*cs})
		}
	case glyphCloud:
		arc(7.5, 14.5, 4, math.Pi, 2*math.Pi)
		arc(12.5, 10.5, 5.5, -1.75, 1.6)
		arc(17.5, 15, 3.5, 0, math.Pi)
		line([2]float32{7.5, 18.5}, [2]float32{17.5, 18.5})
	case glyphPower:
		arc(12, 13, 8, 0.62, 2*math.Pi-0.62)
		line([2]float32{12, 2.5}, [2]float32{12, 11.5})
	}
	paint.FillShape(gtx.Ops, c, clip.Stroke{Path: p.End(), Width: width * k}.Op())
	return D{Size: image.Pt(int(px), int(px))}
}

// ---- animation

const (
	tabAnim   = 220 * time.Millisecond
	powerAnim = 280 * time.Millisecond
)

// easeOut: fast start, soft landing
func easeOut(t float64) float64 {
	t = math.Max(0, math.Min(1, t))
	return 1 - math.Pow(1-t, 3)
}

func mix(a, b color.NRGBA, t float64) color.NRGBA {
	t = math.Max(0, math.Min(1, t))
	m := func(x, y uint8) uint8 { return uint8(float64(x)*(1-t) + float64(y)*t + 0.5) }
	return color.NRGBA{m(a.R, b.R), m(a.G, b.G), m(a.B, b.B), m(a.A, b.A)}
}

// colorAnim moves a colour to a new target over powerAnim
type colorAnim struct {
	from, to color.NRGBA
	start    time.Time
	set      bool
}

func (a *colorAnim) at(now time.Time, target color.NRGBA) (color.NRGBA, bool) {
	if !a.set {
		a.from, a.to, a.set = target, target, true
	}
	if target != a.to {
		a.from, _ = a.at(now, a.to)
		a.to, a.start = target, now
	}
	t := float64(now.Sub(a.start)) / float64(powerAnim)
	if t >= 1 {
		return a.to, false
	}
	return mix(a.from, a.to, easeOut(t)), true
}

// ---- the frame: sidebar and page

func (v *view) themeDark() bool {
	switch v.ctl.settings().Theme {
	case "light":
		return false
	case "dark":
		return true
	}
	if time.Since(v.sysChecked) > 3*time.Second {
		v.sysLight, v.sysChecked = systemLight(), time.Now()
	}
	return !v.sysLight
}

type zipResult struct {
	filename string
	err      error
}

func (v *view) frame(gtx C) {
	if v.zipDone != nil {
		select {
		case result := <-v.zipDone:
			v.zipDone = nil
			v.zipError = result.err != nil
			if v.zipError {
				v.reportMsg = "Не удалось записать ZIP. Проверьте права на папку reports и свободное место."
			} else {
				v.reportMsg = "Сохранено в reports · " + result.filename
				if v.open != nil {
					v.open(filepath.Join(appDir(), "reports"))
				}
			}
		default:
		}
	}

	if v.reportDone != nil {
		select {
		case report := <-v.reportDone:
			v.reportDone = nil
			gtx.Execute(clipboard.WriteCmd{Type: "application/text", Data: io.NopCloser(strings.NewReader(report))})
			v.reportMsg = "Отчёт скопирован."
		default:
		}
	}
	if dark := v.themeDark(); dark != v.dark || !v.themed {
		v.dark, v.themed = dark, true
		if dark {
			usePalette(darkPalette)
		} else {
			usePalette(lightPalette)
		}
		v.th.Palette = material.Palette{Bg: colBg, Fg: colText, ContrastBg: colGreen, ContrastFg: colOnGreen}
		if v.onTheme != nil {
			v.onTheme(dark)
		}
	}
	for i := range v.tabs {
		if v.tabs[i].Clicked(gtx) && v.tab != tab(i) {
			v.prevTab, v.tab, v.tabSince = v.tab, tab(i), gtx.Now
			if v.tab == tabSettings {
				v.draftFor = 0
			}
		}
	}
	if v.power.Clicked(gtx) {
		st, _ := v.ctl.state()
		if st != stateOff || wintunCheck() == "" {
			go v.ctl.toggle()
		}
	}
	if v.openLog.Clicked(gtx) {
		logs.Lock()
		p := logs.path
		logs.Unlock()
		if p != "" && v.open != nil {
			v.open(p)
		}
	}
	if v.openUpdate.Clicked(gtx) && v.open != nil {
		v.open(releasesURL)
	}
	v.animating = false
	paint.Fill(gtx.Ops, colBg)
	layout.Flex{}.Layout(gtx,
		layout.Rigid(v.sidebar),
		layout.Flexed(1, func(gtx C) D {
			// the page fades in and slides up a little after a tab switch
			// (no layer at all once the transition is over: an opacity layer costs a render pass)
			if t := easeOut(float64(gtx.Now.Sub(v.tabSince)) / float64(tabAnim)); t < 1 {
				v.animating = true
				defer paint.PushOpacity(gtx.Ops, float32(0.35+0.65*t)).Pop()
				defer pushOffset(gtx, 0, int(float64(gtx.Dp(14))*(1-t))).Pop()
			}
			return layout.UniformInset(unit.Dp(24)).Layout(gtx, func(gtx C) D {
				switch v.tab {
				case tabSummary:
					return v.summary(gtx)
				case tabLog:
					return v.logTab(gtx)
				case tabWarp:
					return v.warpTab(gtx)
				case tabSettings:
					return v.settingsTab(gtx)
				}
				return v.mainTab(gtx)
			})
		}))
	if v.animating {
		gtx.Execute(op.InvalidateCmd{})
	} else if v.reportDone != nil || v.zipDone != nil {
		gtx.Execute(op.InvalidateCmd{At: gtx.Now.Add(50 * time.Millisecond)})
	}
}

func (v *view) sidebar(gtx C) D {
	w := gtx.Dp(200)
	gtx.Constraints = layout.Exact(image.Pt(w, gtx.Constraints.Max.Y))
	paint.FillShape(gtx.Ops, colSide, clip.Rect{Max: gtx.Constraints.Max}.Op())
	glyphs := []glyph{glyphHome, glyphList, glyphLog, glyphCloud, glyphGear}
	return layout.Inset{Top: 22, Bottom: 18, Left: 14, Right: 14}.Layout(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(func(gtx C) D {
				return layout.Inset{Left: 6, Bottom: 24}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						// 96 image pixels shown as 38 dp
						layout.Rigid(widget.Image{Src: v.logo, Scale: 38.0 / 96}.Layout),
						hspace(10),
						layout.Rigid(func(gtx C) D {
							kids := []layout.FlexChild{
								layout.Rigid(bold(v.label(18, colText, "fnport")).Layout),
								layout.Rigid(v.label(11, colMuted, version).Layout),
							}
							if up := latestUpdate(); up != "" {
								kids = append(kids, layout.Rigid(func(gtx C) D {
									return v.openUpdate.Layout(gtx, v.label(11, colGreen, "доступна v"+up).Layout)
								}))
							}
							return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
						}))
				})
			}),
			layout.Rigid(func(gtx C) D { return v.nav(gtx, glyphs) }),
			layout.Flexed(1, func(gtx C) D { return D{Size: image.Pt(0, gtx.Constraints.Min.Y)} }),
			layout.Rigid(func(gtx C) D {
				c, s := v.stateLook()
				return layout.Inset{Left: 8}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D { return dot(gtx, c, 8) }),
						hspace(8),
						layout.Flexed(1, v.label(13, colMuted, s).Layout))
				})
			}))
	})
}

// nav: the tab buttons; the highlight slides from the old tab to the new one
func (v *view) nav(gtx C, glyphs []glyph) D {
	gap := gtx.Dp(4)
	h := v.navItemH
	if h == 0 {
		h = gtx.Dp(42)
	}
	t := easeOut(float64(gtx.Now.Sub(v.tabSince)) / float64(tabAnim))
	if t < 1 {
		v.animating = true
	}
	y := float64(int(v.prevTab)*(h+gap))*(1-t) + float64(int(v.tab)*(h+gap))*t
	hl := clip.UniformRRect(image.Rect(0, int(y), gtx.Constraints.Max.X, int(y)+h), gtx.Dp(10))
	paint.FillShape(gtx.Ops, colCard, hl.Op(gtx.Ops))

	var kids []layout.FlexChild
	for i := range tabNames {
		i := i
		kids = append(kids, layout.Rigid(func(gtx C) D {
			active := v.tab == tab(i)
			return layout.Inset{Bottom: unit.Dp(4)}.Layout(gtx, func(gtx C) D {
				d := v.tabs[i].Layout(gtx, func(gtx C) D {
					gtx.Constraints.Min.X = gtx.Constraints.Max.X
					return layout.Stack{}.Layout(gtx,
						layout.Expanded(func(gtx C) D {
							if v.tabs[i].Hovered() && !active {
								return fill(gtx, colHover, gtx.Dp(10))
							}
							return D{Size: gtx.Constraints.Min}
						}),
						layout.Stacked(func(gtx C) D {
							c, gc := colMuted, colMuted
							if active {
								c, gc = colText, colGreen
							}
							return layout.Inset{Top: 11, Bottom: 11, Left: 12, Right: 12}.Layout(gtx, func(gtx C) D {
								return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
									layout.Rigid(func(gtx C) D { return drawGlyph(gtx, glyphs[i], gc, 20, 1.8) }),
									hspace(12),
									layout.Rigid(v.label(15, c, tabNames[i]).Layout))
							})
						}))
				})
				v.navItemH = d.Size.Y
				return d
			})
		}))
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
}

func (v *view) stateLook() (color.NRGBA, string) {
	st, _ := v.ctl.state()
	switch st {
	case stateStarting:
		return colYellow, "Включается…"
	case stateOn:
		if v.ctl.warn() {
			return colYellow, "Работает, были заморозки"
		}
		return colGreen, "Работает"
	}
	return colMuted, "Выключено"
}

func (v *view) title(s string) layout.FlexChild {
	return layout.Rigid(func(gtx C) D {
		return layout.Inset{Bottom: 16}.Layout(gtx, bold(v.label(22, colText, s)).Layout)
	})
}

// ---- main page: the switch, the beacons, the counters

func (v *view) mainTab(gtx C) D {
	st, errText := v.ctl.state()
	c, s := v.stateLook()
	sub, subC := "Игра идёт напрямую, без fnport.", colMuted
	switch st {
	case stateStarting:
		sub = "Создаю адаптер…"
	case stateOn:
		cs := v.ctl.settings().Connection
		if cs.gameUDPEnabled() {
			sub = "Игра идёт через VPN (" + vpn.ProtocolLabel(cs.Protocol) + ")."
		} else {
			sub = "Игра идёт через fnport: " + v.ctl.fakeLabel() + "."
		}
	}
	if errText != "" && st == stateOff {
		sub, subC = "Не включилось: "+errText, colRed
	} else if p := wintunCheck(); p != "" && st == stateOff {
		sub, subC = p, colRed
	}
	titleC, more := v.titleAnim.at(gtx.Now, c)
	v.animating = v.animating || more
	// a list, so the page scrolls when the check's results make it taller than the window
	return v.list(gtx, &v.mainList, 1, func(gtx C, _ int) D {
		return layout.Inset{Right: 10}.Layout(gtx, func(gtx C) D { return v.mainColumn(gtx, st, titleC, s, sub, subC) })
	})
}

func (v *view) mainColumn(gtx C, st state, titleC color.NRGBA, s, sub string, subC color.NRGBA) D {
	kids := []layout.FlexChild{
		vspace(6),
		layout.Rigid(func(gtx C) D { return layout.Center.Layout(gtx, func(gtx C) D { return v.powerButton(gtx, st) }) }),
		vspace(14),
		layout.Rigid(func(gtx C) D {
			return layout.Center.Layout(gtx, bold(v.label(20, titleC, s)).Layout)
		}),
		vspace(4),
		layout.Rigid(func(gtx C) D {
			l := v.label(13, subC, sub)
			l.Alignment = text.Middle
			return layout.Center.Layout(gtx, l.Layout)
		}),
		vspace(22),
	}
	if vpnName := v.ctl.vpnWarning(); vpnName != "" {
		kids = append(kids,
			layout.Rigid(func(gtx C) D { return v.externalVPNBanner(gtx, vpnName) }),
			vspace(12),
		)
	}
	kids = append(kids,
		layout.Rigid(v.beaconsCard),
		vspace(12),
		layout.Rigid(v.countersCard),
		layout.Rigid(func(gtx C) D {
			s := v.ctl.settings()
			migrateLegacyWarp(&s)
			if st != stateOn || !s.Connection.Enabled {
				return D{}
			}
			return layout.Inset{Top: 12}.Layout(gtx, v.connectionMainCard)
		}),
	)
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
}

func (v *view) warningCallout(gtx C, surface color.NRGBA, radius unit.Dp, title, body string, actions layout.Widget) D {
	gtx.Constraints.Min.X = gtx.Constraints.Max.X
	return layout.Background{}.Layout(gtx,
		func(gtx C) D {
			sz := gtx.Constraints.Min
			rr := gtx.Dp(radius)
			r := clip.UniformRRect(image.Rectangle{Max: sz}, rr)
			paint.FillShape(gtx.Ops, surface, r.Op(gtx.Ops))
			border := color.NRGBA{R: colYellow.R, G: colYellow.G, B: colYellow.B, A: 0x48}
			paint.FillShape(gtx.Ops, border, clip.Stroke{Path: r.Path(gtx.Ops), Width: float32(gtx.Dp(1))}.Op())
			return D{Size: sz}
		},
		func(gtx C) D {
			return layout.Inset{Top: 14, Bottom: 14, Left: 18, Right: 18}.Layout(gtx, func(gtx C) D {
				kids := []layout.FlexChild{
					layout.Rigid(bold(v.label(14, colYellow, title)).Layout),
					vspace(5),
					layout.Rigid(v.label(13, colMuted, body).Layout),
				}
				if actions != nil {
					kids = append(kids, vspace(12), layout.Rigid(actions))
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
			})
		})
}

func (v *view) externalVPNBanner(gtx C, adapter string) D {
	return v.warningCallout(gtx, colCard, 12,
		fmt.Sprintf("Включён сторонний VPN («%s»)", adapter),
		"Интернет сейчас идёт через него, поэтому обход fnport не сработает. Выключите сторонний VPN или WARP.",
		nil)
}

func exitName(colo string) string {
	return vpn.ExitName(colo)
}

func vpnPingColor(d time.Duration) (color.NRGBA, string) {
	if d <= 0 {
		return colGray, "—"
	}
	ms := max(int64(1), d.Milliseconds())
	switch {
	case d < 90*time.Millisecond:
		return colGreen, fmt.Sprintf("%d мс", ms)
	case d < 160*time.Millisecond:
		return colYellow, fmt.Sprintf("%d мс", ms)
	default:
		return colRed, fmt.Sprintf("%d мс", ms)
	}
}

func (v *view) connectionMainCard(gtx C) D {
	s := v.ctl.settings()
	migrateLegacyWarp(&s)
	cs := s.Connection
	probing := v.ctl.connectionProbing()
	if v.connProbe.Clicked(gtx) && !probing {
		v.ctl.probeConnectionNow()
		probing = true
	}
	if probing {
		gtx.Execute(op.InvalidateCmd{At: gtx.Now.Add(120 * time.Millisecond)})
	}

	title := vpn.ProtocolLabel(cs.Protocol)
	if modeOfProtocol(cs.Protocol, cs.Enabled) == "vpn" && cs.Subscription != nil {
		if n := cs.Subscription.ActiveNode(); n != nil {
			cleanName, _ := vpn.DisplayNodeName(n.Name)
			if cleanName != "" {
				title = vpn.ProtocolLabel(cs.Protocol) + " · " + cleanName
			}
		}
	}

	dotC := colYellow
	status := v.ctl.connectionStatus()
	canProbe := true
	if cs.Protocol == "warp" {
		if w := v.ctl.warpTunnel(); w != nil {
			dotC = colGreen
			status = fmt.Sprintf("подключён, открыто соединений: %d", w.conns.Load())
		} else {
			canProbe = false
			if strings.HasPrefix(status, "не подключился") {
				dotC = colRed
			} else if status == "" {
				status = "ищет выход…"
			}
		}
	} else {
		switch status {
		case statusVPNOnline:
			dotC = colGreen
		case statusVPNUnverified, statusCoreExited:
			dotC = colRed
		}
	}

	probeLabel := "Проверить"
	if probing {
		probeLabel = "Проверяю…"
	}

	exit := v.ctl.connectionExit()
	return v.card(gtx, func(gtx C) D {
		kids := []layout.FlexChild{
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
					layout.Rigid(func(gtx C) D { return dot(gtx, dotC, 10) }), hspace(10),
					layout.Rigid(bold(v.label(14, colText, title)).Layout), hspace(10),
					layout.Flexed(1, v.label(13, colMuted, status).Layout),
					layout.Rigid(func(gtx C) D {
						if !canProbe {
							return D{}
						}
						return v.smallButton(gtx, &v.connProbe, probeLabel, !probing)
					}))
			}),
		}

		if exit != nil {
			isWARP := cs.Protocol == "warp"
			loc := vpn.FormatExitLocation(*exit, isWARP)
			cc := exit.Country
			if cc == "" && exit.Colo != "" {
				cc = vpn.ColoCountry[exit.Colo]
			}
			pingDur := exit.ServerPing
			if pingDur <= 0 {
				pingDur = exit.RTT
			}
			if loc != "" || pingDur > 0 {
				kids = append(kids, vspace(8), layout.Rigid(func(gtx C) D {
					row := []layout.FlexChild{
						layout.Rigid(v.label(13, colMuted, "Выход:").Layout),
						hspace(8),
					}
					if cc != "" {
						row = append(row,
							layout.Rigid(func(gtx C) D { return drawFlag(gtx, cc, 13) }),
							hspace(7),
						)
					}
					if loc == "" {
						loc = "локация уточняется"
					}
					row = append(row, layout.Flexed(1, v.label(13, colText, loc).Layout))
					if pingDur > 0 {
						pCol, pTxt := vpnPingColor(pingDur)
						row = append(row, hspace(10), layout.Rigid(bold(v.label(13, pCol, pTxt)).Layout))
					}
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx, row...)
				}))
			}
		} else if probing && cs.Protocol != "warp" {
			kids = append(kids, vspace(8), layout.Rigid(v.label(12, colMuted, "Определяю страну, город и пинг до сервера…").Layout))
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
	})
}

// powerButton: a round button with the power symbol; its colours glide between states, and a
// bright arc runs around the ring while fnport starts
func (v *view) powerButton(gtx C, st state) D {
	blocked := st == stateOff && wintunCheck() != ""
	ring, glyphC, bg := colLine, colMuted, colCard
	switch st {
	case stateStarting:
		ring, glyphC = colLine, colYellow
	case stateOn:
		ring, glyphC, bg = colGreen, colGreen, colGreenBg
	}
	if blocked {
		ring, glyphC = color.NRGBA{R: colRed.R, G: colRed.G, B: colRed.B, A: 0x80}, colGray
		gtx = gtx.Disabled()
	} else if v.power.Hovered() && st == stateOff {
		ring, glyphC = colRingHover, colText
	}
	var m1, m2, m3 bool
	ring, m1 = v.ringAnim.at(gtx.Now, ring)
	glyphC, m2 = v.glyphAnim.at(gtx.Now, glyphC)
	bg, m3 = v.fillAnim.at(gtx.Now, bg)
	v.animating = v.animating || m1 || m2 || m3 || st == stateStarting
	return v.power.Layout(gtx, func(gtx C) D {
		d := gtx.Dp(132)
		sz := image.Pt(d, d)
		paint.FillShape(gtx.Ops, bg, clip.Ellipse{Max: sz}.Op(gtx.Ops))
		w := float32(gtx.Dp(3))
		r := float32(d)/2 - w/2
		circle := func(c color.NRGBA, from, to float64) {
			var p clip.Path
			p.Begin(gtx.Ops)
			const steps = 72
			for i := 0; i <= steps; i++ {
				a := from + (to-from)*float64(i)/steps
				q := f32.Pt(float32(d)/2+r*float32(math.Sin(a)), float32(d)/2-r*float32(math.Cos(a)))
				if i == 0 {
					p.MoveTo(q)
				} else {
					p.LineTo(q)
				}
			}
			paint.FillShape(gtx.Ops, c, clip.Stroke{Path: p.End(), Width: w}.Op())
		}
		circle(ring, 0, 2*math.Pi)
		if st == stateStarting {
			a := float64(gtx.Now.UnixMilli()%1000) / 1000 * 2 * math.Pi
			circle(colYellow, a, a+math.Pi*0.6)
		}
		g := gtx.Dp(56)
		off := (d - g) / 2
		defer pushOffset(gtx, off, off).Pop()
		drawGlyph(gtx, glyphPower, glyphC, 56, 2.4)
		return D{Size: sz}
	})
}

func pingColor(b beacon) (color.NRGBA, string) {
	switch {
	case !b.Checked:
		return colGray, "…"
	case b.RTT == 0:
		return colRed, "нет ответа"
	case b.RTT >= pingHigh:
		return colYellow, fmt.Sprintf("%d мс", b.RTT.Milliseconds())
	}
	return colGreen, fmt.Sprintf("%d мс", b.RTT.Milliseconds())
}

// beaconsCard: the ping to each city; "Проверить" pings again at once
func (v *view) beaconsCard(gtx C) D {
	if v.pingNow.Clicked(gtx) {
		v.ping.kickNow()
	}
	bs := v.ping.snapshot()
	busy := v.ping.busy()
	label := "Проверить"
	if busy {
		label = "Проверяю…"
	}
	return v.card(gtx, func(gtx C) D {
		kids := []layout.FlexChild{
			layout.Rigid(func(gtx C) D {
				return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, bold(v.label(14, colText, "Пинг до серверов Epic")).Layout),
					layout.Rigid(func(gtx C) D { return v.button(gtx, &v.pingNow, label, false, !busy) }))
			}),
			vspace(8),
		}
		if len(bs) == 0 {
			kids = append(kids, layout.Rigid(v.label(13, colMuted, "Ищу маяки…").Layout))
		}
		for _, b := range bs {
			b := b
			c, s := pingColor(b)
			kids = append(kids, layout.Rigid(func(gtx C) D {
				return layout.Inset{Top: 4, Bottom: 4}.Layout(gtx, func(gtx C) D {
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D { return dot(gtx, c, 10) }),
						hspace(10),
						layout.Rigid(func(gtx C) D { return drawFlag(gtx, cityCountry[b.City], 13) }),
						hspace(8),
						layout.Flexed(1, v.label(14, colText, b.City).Layout),
						layout.Rigid(bold(v.label(14, c, s)).Layout))
				})
			}))
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
	})
}

func (v *view) countersCard(gtx C) D {
	s := v.ctl.totals()
	stat := func(value, name string, c color.NRGBA) layout.FlexChild {
		return layout.Flexed(1, func(gtx C) D {
			return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
				layout.Rigid(bold(v.label(20, c, value)).Layout),
				layout.Rigid(v.label(12, colMuted, name).Layout))
		})
	}
	warnIf := func(n int) color.NRGBA {
		if n > 0 {
			return colYellow
		}
		return colText
	}
	return v.card(gtx, func(gtx C) D {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(bold(v.label(14, colText, "За этот запуск")).Layout),
			vspace(10),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{}.Layout(gtx,
					stat(fmt.Sprint(s.GameFlows), "соединений игры", colText),
					stat(fmt.Sprintf("%d / %d", s.Good, s.Tested), "годных портов / проверено", colText),
					stat(fmt.Sprint(s.Frozen), "замёрзло", warnIf(s.Frozen)),
					stat(fmt.Sprint(s.Remaps), "переводов на новый порт", warnIf(s.Remaps)))
			}))
	})
}

// ---- summary: game servers

var cols = []float32{0.12, 0.29, 0.18, 0.15, 0.09, 0.17}

func (v *view) tableRow(gtx C, cells []material.LabelStyle) D {
	var kids []layout.FlexChild
	for i, c := range cells {
		c := c
		c.MaxLines = 1
		if i == 1 {
			c.MaxLines = 2
		}
		kids = append(kids, layout.Flexed(cols[i], c.Layout))
	}
	return layout.Flex{Alignment: layout.Middle}.Layout(gtx, kids...)
}

type regionStat struct {
	region                              geo.CloudRegion
	matches, flows, ok, rescued, failed int
}

func byRegion(flows []flowInfo) []regionStat {
	m := map[geo.CloudRegion]*regionStat{}
	for _, f := range flows {
		r := geo.CloudOf(f.Server.Addr())
		st := m[r]
		if st == nil {
			st = &regionStat{region: r}
			m[r] = st
		}
		st.flows++
		if f.Match {
			st.matches++
		}
		switch {
		case f.Frozen:
			st.failed++
		case f.Remaps > 0:
			st.rescued++
		default:
			st.ok++
		}
	}
	out := make([]regionStat, 0, len(m))
	for _, st := range m {
		out = append(out, *st)
	}
	slices.SortFunc(out, func(a, b regionStat) int {
		return strings.Compare(a.region.Label(), b.region.Label())
	})
	return out
}

var regionCols = []float32{0.335, 0.095, 0.14, 0.15, 0.15, 0.13}

func (v *view) regionsCard(gtx C, flows []flowInfo) D {
	rs := byRegion(flows)
	return v.card(gtx, func(gtx C) D {
		row := func(gtx C, cells []material.LabelStyle, country string) D {
			var kids []layout.FlexChild
			for i, l := range cells {
				i, l := i, l
				l.MaxLines = 1
				if i == 0 {
					l.MaxLines = 2
				}
				kids = append(kids, layout.Flexed(regionCols[i], func(gtx C) D {
					if i > 0 || country == "" {
						return l.Layout(gtx)
					}
					return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
						layout.Rigid(func(gtx C) D { return drawFlag(gtx, country, 12) }), hspace(7),
						layout.Flexed(1, func(gtx C) D {
							return layout.Inset{Right: 9}.Layout(gtx, l.Layout)
						}))
				}))
			}
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx, kids...)
		}
		head := func(s string) material.LabelStyle { return v.label(12, colMuted, s) }
		kids := []layout.FlexChild{
			layout.Rigid(func(gtx C) D {
				return row(gtx, []material.LabelStyle{head("Облако и регион"), head("Матчей"), head("Соединений"), head("Без проблем"),
					head("Переведено"), head("Не удалось")}, "")
			}),
			vspace(6),
		}
		kids = append(kids, layout.Rigid(func(gtx C) D {
			gtx.Constraints.Max.Y = min(gtx.Constraints.Max.Y, gtx.Dp(136))
			return v.list(gtx, &v.regionList, len(rs), func(gtx C, i int) D {
				st := rs[i]
				num := func(n int, warn color.NRGBA) material.LabelStyle {
					col := colText
					if n > 0 {
						col = warn
					}
					return bold(v.label(14, col, fmt.Sprint(n)))
				}
				return layout.Inset{Top: 5, Bottom: 5}.Layout(gtx, func(gtx C) D {
					return row(gtx, []material.LabelStyle{v.label(12, colText, st.region.DisplayLabel()), bold(v.label(14, colText, fmt.Sprint(st.matches))),
						bold(v.label(14, colText, fmt.Sprint(st.flows))), num(st.ok, colGreen), num(st.rescued, colYellow), num(st.failed, colRed)}, st.region.CountryCode())
				})
			})
		}))
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
	})
}

func (v *view) summary(gtx C) D {
	flows := v.ctl.flows()
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		v.title("Сводка"),
		layout.Rigid(func(gtx C) D {
			if len(flows) == 0 {
				return D{}
			}
			return layout.Inset{Bottom: 12}.Layout(gtx, func(gtx C) D { return v.regionsCard(gtx, flows) })
		}),
		layout.Flexed(1, func(gtx C) D {
			if len(flows) == 0 {
				return v.card(gtx, v.label(14, colMuted, "Соединений игры пока не было. Включите fnport и зайдите в матч: здесь появятся "+
					"облака, регионы и порты игровых серверов.").Layout)
			}
			head := func(s string) material.LabelStyle { return v.label(12, colMuted, s) }
			gtx.Constraints.Min = gtx.Constraints.Max
			return v.card(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(func(gtx C) D {
						return v.tableRow(gtx, []material.LabelStyle{head("Порт серв."), head("Облако и регион"), head("Игра → fnport"),
							head("Пакеты ↑ / ↓"), head("Начало"), head("Состояние")})
					}),
					vspace(8),
					layout.Rigid(func(gtx C) D {
						sz := image.Pt(gtx.Constraints.Max.X, gtx.Dp(1))
						paint.FillShape(gtx.Ops, colLine, clip.Rect{Max: sz}.Op())
						return D{Size: sz}
					}),
					layout.Flexed(1, func(gtx C) D {
						return v.list(gtx, &v.flowList, len(flows), func(gtx C, i int) D {
							f := flows[i]
							stC, stS := colMuted, "завершено"
							switch {
							case f.Active && f.Frozen:
								stC, stS = colRed, "замёрзло"
							case f.Remaps > 0:
								stC, stS = colYellow, fmt.Sprintf("переведено ×%d", f.Remaps)
							case f.Active:
								stC, stS = colGreen, "идёт"
							}
							tc := colText
							if !f.Active {
								tc = colMuted
							}
							port := fmt.Sprintf("%d → …", f.GamePort)
							if f.Port != 0 {
								port = fmt.Sprintf("%d → %d", f.GamePort, f.Port)
							}
							return layout.Inset{Top: 7, Bottom: 7}.Layout(gtx, func(gtx C) D {
								return v.tableRow(gtx, []material.LabelStyle{
									v.label(13, tc, fmt.Sprint(f.Server.Port())),
									v.label(12, tc, geo.CloudOf(f.Server.Addr()).DisplayLabel()),
									v.label(13, tc, port),
									v.label(13, tc, fmt.Sprintf("%s / %s", short(f.Out), short(f.In))),
									v.label(13, tc, f.Started.Format("15:04")),
									bold(v.label(13, stC, stS)),
								})
							})
						})
					}))
			})
		}))
}

// short: 12345 -> "12,3к"
func short(n int64) string {
	switch {
	case n >= 1_000_000:
		return strings.Replace(fmt.Sprintf("%.1fМ", float64(n)/1e6), ".", ",", 1)
	case n >= 10_000:
		return strings.Replace(fmt.Sprintf("%.1fк", float64(n)/1e3), ".", ",", 1)
	}
	return fmt.Sprint(n)
}

// ---- log

func (v *view) logTab(gtx C) D {
	lines := logLines()
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		layout.Rigid(func(gtx C) D {
			return layout.Inset{Bottom: 16}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
					layout.Flexed(1, bold(v.label(22, colText, "Журнал")).Layout),
					layout.Rigid(func(gtx C) D { return v.button(gtx, &v.openLog, "Открыть файл", false, true) }))
			})
		}),
		layout.Flexed(1, func(gtx C) D {
			gtx.Constraints.Min = gtx.Constraints.Max
			return v.card(gtx, func(gtx C) D {
				if len(lines) == 0 {
					return v.label(13, colMuted, "Журнал пуст.").Layout(gtx)
				}
				// stick to the newest line only once the lines fill the card; a short log starts at the top
				v.logs.ScrollToEnd = len(lines)*gtx.Dp(19) > gtx.Constraints.Max.Y
				return v.list(gtx, &v.logs, len(lines), func(gtx C, i int) D {
					l := mono(v.label(12, colText, lines[i]))
					if warnLine(lines[i]) {
						l.Color = colYellow
					}
					return layout.Inset{Bottom: 3}.Layout(gtx, l.Layout)
				})
			})
		}))
}

// warnLine: log lines worth yellow (a flow froze or moved, a warning, a failure)
func warnLine(l string) bool {
	for _, s := range []string{"замёрзло (", "переведено на порт", "переведено на локальный порт", "ВНИМАНИЕ", "не включилось", "нет сокета", "ломает", "не прочитан"} {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// ---- settings

// takeDraft fills the settings page from the saved settings
func (v *view) takeDraft() {
	s := v.ctl.settings()
	v.adapters = wnet.Interfaces()
	v.autoAdapter = "Автоматически"
	if info, err := physical(""); err == nil {
		v.autoAdapter = fmt.Sprintf("Автоматически (сейчас «%s»)", info.Alias)
	}
	v.fakeFiles = availableFakes(fakesDir(), s.Fake)
	v.adapter.Value = s.Adapter
	v.fake.Value = s.Fake
	v.ttl = s.FakeTTL
	v.routes.SetText(strings.Join(s.Routes, "\n"))
	v.ports.SetText(strings.Join(s.GamePorts, ", "))
	v.batch.SetText(fmt.Sprint(s.ProbeBatch))
	v.rounds.SetText(fmt.Sprint(s.MaxRounds))
	v.budget.SetText(fmt.Sprint(s.ProbeBudget))
	v.passthru.Value = s.Passthrough
	v.theme.Value = s.Theme
	if v.theme.Value == "" {
		v.theme.Value = "system"
	}
}

// draft: the settings as edited on the page
func (v *view) draft() settings {
	s := v.ctl.settings()
	s.Adapter, s.Fake, s.FakeTTL, s.Passthrough, s.Theme = v.adapter.Value, v.fake.Value, v.ttl, v.passthru.Value, v.theme.Value
	s.Routes = nil
	for _, l := range strings.Split(v.routes.Text(), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			s.Routes = append(s.Routes, l)
		}
	}
	s.GamePorts = nil
	for _, p := range strings.FieldsFunc(v.ports.Text(), func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		s.GamePorts = append(s.GamePorts, p)
	}
	num := func(e *widget.Editor, d int) int {
		if n, err := strconv.Atoi(strings.TrimSpace(e.Text())); err == nil {
			return n
		}
		return d
	}
	s.ProbeBatch, s.MaxRounds, s.ProbeBudget = num(&v.batch, s.ProbeBatch), num(&v.rounds, s.MaxRounds), num(&v.budget, s.ProbeBudget)
	return s
}

func (v *view) settingsTab(gtx C) D {
	if v.draftFor == 0 {
		v.takeDraft()
		v.draftFor = 1
	}
	if v.ttlMinus.Clicked(gtx) && v.ttl > 1 {
		v.ttl--
	}
	if v.ttlPlus.Clicked(gtx) && v.ttl < 32 {
		v.ttl++
	}
	if v.openFakes.Clicked(gtx) && v.open != nil {
		v.open(fakesDir())
	}
	if v.licenses.Clicked(gtx) && v.open != nil {
		if p, err := writeLicenses(); err == nil {
			v.open(p)
		}
	}
	if v.reset.Clicked(gtx) {
		v.takeDraft()
		v.saveMsg = ""
	}
	if v.save.Clicked(gtx) {
		s := v.draft()
		go func() {
			if err := v.ctl.update(func(cur *settings) error {
				cur.Adapter, cur.Fake, cur.FakeTTL, cur.Passthrough, cur.Theme = s.Adapter, s.Fake, s.FakeTTL, s.Passthrough, s.Theme
				cur.Routes, cur.GamePorts = s.Routes, s.GamePorts
				cur.ProbeBatch, cur.MaxRounds, cur.ProbeBudget = s.ProbeBatch, s.MaxRounds, s.ProbeBudget
				return nil
			}); err != nil {
				v.saveMsg, v.saveErr = err.Error(), true
			} else {
				v.saveMsg, v.saveErr = "Сохранено.", false
			}
			changes.Add(1)
		}()
	}
	if v.checkDone != nil {
		select {
		case err := <-v.checkDone:
			v.checkDone = nil
			v.checkErr = err != nil
			if err != nil {
				v.checkMsg = err.Error()
			} else {
				v.checkMsg = "fnport включён. Можно искать матч."
				v.draftFor = 0
				v.prevTab, v.tab, v.tabSince = v.tab, tabMain, gtx.Now
				v.animating = true
			}
		default:
		}
	}
	running, lines, res, wait := v.check.state()
	if v.runCheck.Clicked(gtx) && !running && wait <= 0 && v.checkDone == nil {
		v.check.start(v.ctl.settings())
		v.reportMsg, v.checkMsg = "", ""
	}
	if v.saveZIP.Clicked(gtx) && v.reportDone == nil && v.zipDone == nil {
		done := make(chan zipResult, 1)
		v.zipDone, v.reportMsg, v.zipError = done, "Готовлю архив…", false
		go func(c *controller) {
			filename, err := c.saveDiagnostics(filepath.Join(appDir(), "reports"), time.Now())
			done <- zipResult{filename, err}
		}(v.ctl)
	}
	if v.copyReport.Clicked(gtx) && v.reportDone == nil && v.zipDone == nil {
		v.zipError = false
		now, report := time.Now(), v.ctl.report(res)
		snapshot := v.ctl.fortniteSnapshot()
		done := make(chan string, 1)
		v.reportDone, v.reportMsg = done, "Готовлю отчёт…"
		go func() {
			done <- snapshot.withRecentFortniteLog(report, now)
		}()
	}
	if v.openIssue.Clicked(gtx) && v.open != nil {
		v.open(issueURL)
	}
	if v.applyCheck.Clicked(gtx) && res != nil && !running && v.checkDone == nil {
		st, _ := v.ctl.state()
		if st != stateStarting {
			done := make(chan error, 1)
			v.checkDone = done
			v.checkMsg, v.checkErr = "Включаю fnport…", false
			rec := res.Recommend
			go func() {
				done <- v.ctl.startFromCheck(rec)
				changes.Add(1)
			}()
		}
	}
	sections := []layout.Widget{
		func(gtx C) D { return v.checkCard(gtx, running, lines, res, wait) },
		v.themeCard,
		v.adapterCard,
		v.fakeCard,
		v.advancedCard,
		v.aboutCard,
	}
	return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
		v.title("Настройки"),
		layout.Flexed(1, func(gtx C) D {
			// A handful of unequal cards form one page. Virtualizing them separately
			// makes Gio estimate its height from the cards currently in view, so
			// the scrollbar jumps as the large check result leaves the viewport.
			return v.list(gtx, &v.page, 1, func(gtx C, _ int) D {
				kids := make([]layout.FlexChild, 0, len(sections))
				for _, section := range sections {
					kids = append(kids, layout.Rigid(func(gtx C) D {
						return layout.Inset{Bottom: 12, Right: 10}.Layout(gtx, section)
					}))
				}
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
			})
		}),
		vspace(10),
		layout.Rigid(func(gtx C) D {
			msgC := colGreen
			if v.saveErr {
				msgC = colRed
			}
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return v.button(gtx, &v.save, "Сохранить", true, true) }),
				hspace(10),
				layout.Rigid(func(gtx C) D { return v.button(gtx, &v.reset, "Отменить изменения", false, true) }),
				hspace(14),
				layout.Flexed(1, v.label(13, msgC, v.saveMsg).Layout))
		}))
}

func (v *view) sectionTitle(s, hint string) []layout.FlexChild {
	kids := []layout.FlexChild{layout.Rigid(bold(v.label(15, colText, s)).Layout)}
	if hint != "" {
		kids = append(kids, vspace(4), layout.Rigid(v.label(12, colMuted, hint).Layout))
	}
	return append(kids, vspace(12))
}

// checkNextStep always gives a finished check a visible next action. Clean beacons do not
// establish that game servers pass too; an inconclusive check can still be tried in a match.
func checkNextStep(r *checkResult, st state) (string, string) {
	if r.Recommend != nil {
		if st == stateOn {
			return "Применить настройки", "fnport уже включён. Применение рекомендации может перезапустить соединения."
		}
		return "Применить и включить fnport", "Кнопка сохранит рекомендованные фейк и TTL и включит fnport."
	}
	if st == stateOn {
		return "fnport уже включён", "Попробуйте найти матч. Если не получится, скопируйте отчёт после попытки."
	}
	if r.Freeze == "no_reply" || r.Freeze == "unclear" || r.Freeze == "" {
		return "Включить с текущими настройками", "Проверка не дала определённого результата. Можно попробовать текущие настройки в игре."
	}
	return "Включить fnport", "Проверка не предложила менять настройки. Включите fnport и попробуйте найти матч."
}

func (v *view) checkCard(gtx C, running bool, lines []string, res *checkResult, wait time.Duration) D {
	return v.card(gtx, func(gtx C) D {
		kids := v.sectionTitle("Проверка провайдера", "Сохраняет ли роутер порт, есть ли заморозка, какие фейк и TTL подходят. "+
			"Около 1–3 минут, пробы с паузами, чтобы не насторожить провайдера.")
		label := "Проверить"
		enabled := !running && wait <= 0
		if running {
			label = "Идёт проверка…"
		} else if wait > 0 {
			label = fmt.Sprintf("Снова можно через %d с", int(wait.Seconds())+1)
		}
		kids = append(kids, layout.Rigid(func(gtx C) D {
			return v.button(gtx, &v.runCheck, label, false, enabled && v.checkDone == nil)
		}))
		if res != nil && !running {
			st, _ := v.ctl.state()
			action, hint := checkNextStep(res, st)
			canStart := st != stateStarting && (st != stateOn || res.Recommend != nil) && v.checkDone == nil
			if v.checkDone != nil {
				action = "Включаю fnport…"
			}
			kids = append(kids, vspace(12), layout.Rigid(v.label(13, colMuted, hint).Layout), vspace(8),
				layout.Rigid(func(gtx C) D { return v.button(gtx, &v.applyCheck, action, true, canStart) }))
			if v.checkMsg != "" {
				c := colGreen
				if v.checkErr {
					c = colRed
				}
				kids = append(kids, vspace(8), layout.Rigid(v.label(13, c, v.checkMsg).Layout))
			}
		}
		if len(lines) > 0 {
			show := lines
			if len(show) > 14 {
				show = show[len(show)-14:]
			}
			kids = append(kids, vspace(12))
			for _, l := range show {
				l := l
				kids = append(kids, layout.Rigid(mono(v.label(12, colMuted, l)).Layout))
			}
		}
		if res != nil {
			kids = append(kids, vspace(10))
			for _, l := range res.Summary {
				l := l
				c := colText
				if strings.Contains(l, "МЕНЯЕТ") || strings.Contains(l, "убивает") {
					c = colYellow
				}
				kids = append(kids, layout.Rigid(func(gtx C) D {
					return layout.Inset{Bottom: 3}.Layout(gtx, v.label(13, c, "• "+l).Layout)
				}))
			}
		}
		ready := v.reportDone == nil && v.zipDone == nil
		kids = append(kids, vspace(12), layout.Rigid(func(gtx C) D {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(func(gtx C) D { return v.button(gtx, &v.copyReport, "Скопировать отчёт", false, ready) }),
				hspace(8),
				layout.Rigid(func(gtx C) D { return v.button(gtx, &v.saveZIP, "Сохранить ZIP", false, ready) }),
				hspace(8),
				layout.Rigid(func(gtx C) D { return v.button(gtx, &v.openIssue, "Создать issue", false, true) }))
		}), vspace(8), layout.Rigid(v.label(12, colMuted, "Скопируйте отчёт сразу после ошибки. Проверять провайдера не нужно. Если нужны подробности, сохраните ZIP со статистикой fnport и событиями Fortnite. В нём нет IP и исходных логов. Отправка вручную.").Layout))
		if v.reportMsg != "" {
			col := colGreen
			if v.zipError {
				col = colRed
			}
			kids = append(kids, vspace(6), layout.Rigid(v.label(13, col, v.reportMsg).Layout))
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
	})
}

func (v *view) themeCard(gtx C) D {
	return v.card(gtx, func(gtx C) D {
		kids := v.sectionTitle("Оформление", "")
		kids = append(kids, layout.Rigid(func(gtx C) D {
			return layout.Flex{}.Layout(gtx,
				v.radio("system", "Как в Windows", &v.theme), hspace(18),
				v.radio("dark", "Тёмная", &v.theme), hspace(18),
				v.radio("light", "Светлая", &v.theme))
		}))
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
	})
}

func (v *view) radio(key, text string, group *widget.Enum) layout.FlexChild {
	return layout.Rigid(func(gtx C) D {
		rb := material.RadioButton(v.th, group, key, text)
		rb.Color, rb.IconColor, rb.Size = colText, colGreen, unit.Dp(20)
		return rb.Layout(gtx)
	})
}

func (v *view) adapterCard(gtx C) D {
	auto := v.autoAdapter
	if auto == "" {
		auto = "Автоматически"
	}
	return v.card(gtx, func(gtx C) D {
		kids := v.sectionTitle("Сетевой адаптер", "Через какой адаптер fnport выходит в интернет.")
		kids = append(kids, v.radio("", auto, &v.adapter))
		for _, a := range v.adapters {
			s := a.Alias
			if a.Desc != "" {
				s += " — " + a.Desc
			}
			if a.Tunnel {
				s += " (похоже на VPN)"
			}
			kids = append(kids, v.radio(a.Alias, s, &v.adapter))
		}
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
	})
}

func (v *view) fakeCard(gtx C) D {
	return v.card(gtx, func(gtx C) D {
		kids := v.sectionTitle("Фейк", "Пользовательские файлы берутся из папки fakes. Если выбранного штатного файла нет, fnport использует встроенную копию.")
		kids = append(kids, v.radio("", "Без фейка", &v.fake))
		for _, f := range v.fakeFiles {
			kids = append(kids, v.radio(f.Name, fmt.Sprintf("%s   (%s)", fakes.Label(f.Name), f.Name), &v.fake))
		}
		kids = append(kids, vspace(12), layout.Rigid(func(gtx C) D {
			return layout.Flex{Alignment: layout.Middle}.Layout(gtx,
				layout.Rigid(v.label(14, colText, "TTL фейка").Layout),
				hspace(14),
				layout.Rigid(func(gtx C) D { return v.button(gtx, &v.ttlMinus, "−", false, v.ttl > 1) }),
				layout.Rigid(func(gtx C) D {
					return layout.Inset{Left: 14, Right: 14}.Layout(gtx, bold(v.label(16, colText, fmt.Sprint(v.ttl))).Layout)
				}),
				layout.Rigid(func(gtx C) D { return v.button(gtx, &v.ttlPlus, "+", false, v.ttl < 32) }),
				layout.Flexed(1, func(gtx C) D { return D{Size: image.Pt(gtx.Constraints.Min.X, 0)} }),
				layout.Rigid(func(gtx C) D { return v.button(gtx, &v.openFakes, "Открыть папку", false, true) }))
		}))
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
	})
}

// aboutCard: the version and the license texts of what is built into the program
func (v *view) aboutCard(gtx C) D {
	return v.card(gtx, func(gtx C) D {
		kids := v.sectionTitle("О программе", "fnport "+version+", открытый код: github.com/YUNGSLXRD/fnport. "+
			"Внутри Wintun, gVisor, Gio, шрифт Inter и другие библиотеки с открытыми лицензиями.")
		kids = append(kids, layout.Rigid(func(gtx C) D { return v.button(gtx, &v.licenses, "Лицензии", false, true) }))
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
	})
}

// field: an editor on a dark rounded background
func (v *view) field(gtx C, e *widget.Editor, hint string, minLines int) D {
	return layout.Background{}.Layout(gtx,
		func(gtx C) D { return fill(gtx, colField, gtx.Dp(8)) },
		func(gtx C) D {
			return layout.UniformInset(unit.Dp(10)).Layout(gtx, func(gtx C) D {
				ed := material.Editor(v.th, e, hint)
				ed.Color, ed.HintColor, ed.SelectionColor = colText, colGray, color.NRGBA{colGreen.R, colGreen.G, colGreen.B, 0x55}
				ed.TextSize = unit.Sp(13)
				ed.Font.Typeface = fonts.Mono
				gtx.Constraints.Min.X = gtx.Constraints.Max.X
				gtx.Constraints.Min.Y = gtx.Dp(unit.Dp(18 * minLines))
				return ed.Layout(gtx)
			})
		})
}

func (v *view) advancedCard(gtx C) D {
	labeled := func(name string, w layout.Widget) layout.FlexChild {
		return layout.Rigid(func(gtx C) D {
			return layout.Inset{Bottom: 12}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(v.label(13, colMuted, name).Layout),
					vspace(6),
					layout.Rigid(w))
			})
		})
	}
	small := func(name string, e *widget.Editor) layout.FlexChild {
		return layout.Flexed(1, func(gtx C) D {
			return layout.Inset{Right: 10}.Layout(gtx, func(gtx C) D {
				return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
					layout.Rigid(v.label(13, colMuted, name).Layout),
					vspace(6),
					layout.Rigid(func(gtx C) D { return v.field(gtx, e, "", 1) }))
			})
		})
	}
	return v.card(gtx, func(gtx C) D {
		kids := v.sectionTitle("Дополнительно", "Менять, только если понимаете зачем. «Отменить изменения» вернёт сохранённое.")
		kids = append(kids,
			labeled("Сети, которые идут через fnport (по одной в строке)", func(gtx C) D { return v.field(gtx, &v.routes, "3.0.0.0/8", 6) }),
			labeled("Порты игровых серверов", func(gtx C) D { return v.field(gtx, &v.ports, "9000-9999, 15000-15999", 1) }),
			layout.Rigid(func(gtx C) D {
				return layout.Flex{}.Layout(gtx,
					small("Портов за раунд", &v.batch),
					small("Раундов на соединение", &v.rounds),
					small("Проверок в минуту", &v.budget))
			}),
			vspace(12),
			layout.Rigid(func(gtx C) D {
				cb := material.CheckBox(v.th, &v.passthru, "Только пропуск через адаптер, без проверок и фейка (их делает fnport на роутере)")
				cb.Color, cb.IconColor, cb.Size = colText, colGreen, unit.Dp(20)
				return cb.Layout(gtx)
			}))
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx, kids...)
	})
}

func pushOffset(gtx C, x, y int) op.TransformStack {
	return op.Offset(image.Pt(x, y)).Push(gtx.Ops)
}

// ---- smooth scrolling: a wheel notch moves a list by 120 px at once; here it glides

type smoothScroll struct {
	remain float32 // pixels still to scroll
}

func (v *view) scrollOf(l *widget.List) *smoothScroll {
	if v.scrolls == nil {
		v.scrolls = map[*widget.List]*smoothScroll{}
	}
	ss := v.scrolls[l]
	if ss == nil {
		ss = &smoothScroll{}
		v.scrolls[l] = ss
	}
	return ss
}

// list lays out a scrollable list whose mouse wheel glides over a few frames
func (v *view) list(gtx C, l *widget.List, n int, el layout.ListElement) D {
	ss := v.scrollOf(l)
	lo, hi := -1<<20, 1<<20
	if l.Position.First == 0 {
		lo = min(0, -l.Position.Offset)
	}
	if l.Position.First+l.Position.Count >= n {
		hi = max(0, -l.Position.OffsetLast)
	}
	for {
		ev, ok := gtx.Event(pointer.Filter{Target: ss, Kinds: pointer.Scroll, ScrollY: pointer.ScrollRange{Min: lo, Max: hi}})
		if !ok {
			break
		}
		if e, ok := ev.(pointer.Event); ok {
			ss.remain += e.Scroll.Y
		}
	}
	if ss.remain != 0 {
		step := ss.remain / 3
		if math.Abs(float64(step)) < 1 {
			step = ss.remain
		}
		px := int(math.Round(float64(step)))
		if px == 0 {
			px = int(math.Copysign(1, float64(ss.remain)))
		}
		l.Position.Offset += px
		ss.remain -= float32(px)
		if math.Abs(float64(ss.remain)) < 0.5 {
			ss.remain = 0
		}
		l.Position.BeforeEnd = true
		v.animating = true
		gtx.Execute(op.InvalidateCmd{})
	}
	return material.List(v.th, l).Layout(gtx, n, func(gtx C, i int) D {
		// Register before content: a nested list's wheel handler is above its parent.
		// The old full-viewport overlay was registered after children and stole events.
		rec := op.Record(gtx.Ops)
		d := el(gtx, i)
		call := rec.Stop()
		area := clip.Rect{Max: d.Size}.Push(gtx.Ops)
		pass := pointer.PassOp{}.Push(gtx.Ops)
		event.Op(gtx.Ops, ss)
		pass.Pop()
		call.Add(gtx.Ops)
		area.Pop()
		return d
	})
}
