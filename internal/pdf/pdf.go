// Package pdf is a small, dependency-free PDF 1.4 writer: A4 pages, the three
// standard fonts (Helvetica, Helvetica-Bold, Courier), wrapped paragraphs,
// coloured badges and paginated tables with repeating header rows.
//
// Output is deterministic (no timestamps, no random IDs), so a report that is
// rendered twice from the same data has the same SHA-256.
package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	pageW, pageH = 595.28, 841.89
	margin       = 40.0
	contentW     = pageW - 2*margin
	footerH      = 30.0
)

// RGB colour, components 0..1.
type RGB struct{ R, G, B float64 }

var (
	Black  = RGB{0.06, 0.09, 0.16}
	Grey   = RGB{0.40, 0.45, 0.55}
	Light  = RGB{0.95, 0.96, 0.98}
	White  = RGB{1, 1, 1}
	Navy   = RGB{0.10, 0.18, 0.35}
	Red    = RGB{0.86, 0.15, 0.15}
	Amber  = RGB{0.85, 0.47, 0.02}
	Blue   = RGB{0.15, 0.39, 0.92}
	Green  = RGB{0.09, 0.64, 0.29}
	Slate  = RGB{0.39, 0.45, 0.55}
	Border = RGB{0.88, 0.90, 0.93}
)

// LevelColor maps severity / level names to badge colours.
func LevelColor(level string) RGB {
	switch strings.ToLower(level) {
	case "critical", "high", "high-risk phishing":
		return Red
	case "medium", "suspicious":
		return Amber
	case "low":
		return Blue
	case "owned", "clean", "ok":
		return Green
	}
	return Slate
}

type font int

const (
	Regular font = iota
	Bold
	Mono
)

func (f font) name() string { return [...]string{"F1", "F2", "F3"}[f] }

// Doc builds a document page by page.
type Doc struct {
	Title  string
	Footer string // text left of the page number
	pages  []*bytes.Buffer
	cur    *bytes.Buffer
	y      float64 // distance from the top of the page
}

func New(title, footer string) *Doc {
	d := &Doc{Title: title, Footer: footer}
	d.newPage()
	return d
}

func (d *Doc) newPage() {
	d.cur = &bytes.Buffer{}
	d.pages = append(d.pages, d.cur)
	d.y = margin
}

func (d *Doc) ensure(h float64) {
	if d.y+h > pageH-margin-footerH {
		d.newPage()
	}
}

// PageBreak starts a new page.
func (d *Doc) PageBreak() { d.newPage() }

// Space adds vertical space.
func (d *Doc) Space(h float64) { d.y += h }

// ---- text measurement ------------------------------------------------------

var helv = [95]int{278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
	1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
	333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
	556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584}

var helvB = [95]int{278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
	975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
	333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
	611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584}

func charW(f font, b byte) float64 {
	if f == Mono {
		return 600
	}
	if b >= 32 && b <= 126 {
		if f == Bold {
			return float64(helvB[b-32])
		}
		return float64(helv[b-32])
	}
	return 556
}

// TextWidth returns the width of s in points at the given size.
func TextWidth(f font, size float64, s string) float64 {
	w := 0.0
	for _, b := range []byte(encode(s)) {
		w += charW(f, b)
	}
	return w * size / 1000
}

// encode maps UTF-8 to WinAnsi (Latin-1 range kept, everything else '?').
func encode(s string) string {
	var out []byte
	for _, r := range s {
		switch {
		case r == '\t':
			out = append(out, ' ', ' ', ' ', ' ')
		case r == '\n' || r == '\r':
			out = append(out, ' ')
		case r >= 32 && r <= 126, r >= 161 && r <= 255:
			out = append(out, byte(r))
		case r == '•':
			out = append(out, 149)
		case r == '–' || r == '—':
			out = append(out, '-')
		case r == '‘' || r == '’':
			out = append(out, '\'')
		case r == '“' || r == '”':
			out = append(out, '"')
		default:
			out = append(out, '?')
		}
	}
	return string(out)
}

func escape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `(`, `\(`, `)`, `\)`)
	return r.Replace(s)
}

// wrap breaks s into lines no wider than width; very long tokens (hashes,
// defanged URLs) are split inside the token.
func wrap(f font, size float64, s string, width float64) []string {
	var lines []string
	for _, para := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		cur := ""
		flush := func() {
			lines = append(lines, cur)
			cur = ""
		}
		for _, word := range strings.Fields(para) {
			for TextWidth(f, size, word) > width { // hard-split an over-long token
				n := 1
				for n < utf8.RuneCountInString(word) && TextWidth(f, size, string([]rune(word)[:n+1])) <= width {
					n++
				}
				if cur != "" {
					flush()
				}
				cur = string([]rune(word)[:n])
				flush()
				word = string([]rune(word)[n:])
			}
			if word == "" {
				continue
			}
			try := word
			if cur != "" {
				try = cur + " " + word
			}
			if TextWidth(f, size, try) > width && cur != "" {
				flush()
				cur = word
			} else {
				cur = try
			}
		}
		lines = append(lines, cur)
	}
	return lines
}

// ---- drawing primitives ------------------------------------------------------

func (d *Doc) color(c RGB, fill bool) {
	op := "RG"
	if fill {
		op = "rg"
	}
	fmt.Fprintf(d.cur, "%.3f %.3f %.3f %s\n", c.R, c.G, c.B, op)
}

func (d *Doc) rect(x, top, w, h float64, c RGB) {
	d.color(c, true)
	fmt.Fprintf(d.cur, "%.2f %.2f %.2f %.2f re f\n", x, pageH-top-h, w, h)
}

func (d *Doc) hline(x1, x2, top float64, c RGB) {
	d.color(c, false)
	fmt.Fprintf(d.cur, "0.5 w %.2f %.2f m %.2f %.2f l S\n", x1, pageH-top, x2, pageH-top)
}

func (d *Doc) text(x, baselineTop float64, f font, size float64, c RGB, s string) {
	d.color(c, true)
	fmt.Fprintf(d.cur, "BT /%s %.1f Tf %.2f %.2f Td (%s) Tj ET\n", f.name(), size, x, pageH-baselineTop, escape(encode(s)))
}

// ---- document-level helpers ---------------------------------------------------

// Title draws the big heading and a grey subtitle line.
func (d *Doc) Heading(s string, size float64) {
	d.ensure(size * 2)
	d.text(margin, d.y+size, Bold, size, Navy, s)
	d.y += size * 1.5
}

func (d *Doc) Subtitle(s string) {
	for _, l := range wrap(Regular, 9, s, contentW) {
		d.ensure(12)
		d.text(margin, d.y+9, Regular, 9, Grey, l)
		d.y += 12
	}
	d.y += 4
}

// Section draws a section title with a rule.
func (d *Doc) Section(s string) {
	d.ensure(34)
	d.y += 10
	d.text(margin, d.y+13, Bold, 13, Navy, s)
	d.y += 18
	d.hline(margin, margin+contentW, d.y, Border)
	d.y += 8
}

// Para writes wrapped body text.
func (d *Doc) Para(s string) { d.paraFont(Regular, 9.5, Black, s) }

// Code writes monospaced wrapped text (hashes, IOCs).
func (d *Doc) Code(s string) { d.paraFont(Mono, 8, Black, s) }

func (d *Doc) paraFont(f font, size float64, c RGB, s string) {
	lh := size * 1.35
	for _, l := range wrap(f, size, s, contentW) {
		d.ensure(lh)
		d.text(margin, d.y+size, f, size, c, l)
		d.y += lh
	}
	d.y += 3
}

// KV writes "Key: value" rows (value wraps beside the key).
func (d *Doc) KV(k, v string) {
	const kw = 120.0
	lines := wrap(Regular, 9.5, v, contentW-kw)
	for i, l := range lines {
		d.ensure(13)
		if i == 0 {
			d.text(margin, d.y+9.5, Bold, 9.5, Grey, k)
		}
		d.text(margin+kw, d.y+9.5, Regular, 9.5, Black, l)
		d.y += 13
	}
}

// Badge draws a coloured pill at the current line and returns its width.
func (d *Doc) Badge(label string, c RGB) {
	w := TextWidth(Bold, 9, label) + 14
	d.ensure(18)
	d.rect(margin, d.y, w, 16, c)
	d.text(margin+7, d.y+11.5, Bold, 9, White, label)
	d.y += 22
}

// ScoreBox draws a large score with a level badge ("risk score 72 / 100 HIGH").
func (d *Doc) ScoreBox(label string, score int, level string) {
	d.ensure(60)
	c := LevelColor(level)
	d.rect(margin, d.y, 90, 50, c)
	s := fmt.Sprint(score)
	d.text(margin+(90-TextWidth(Bold, 26, s))/2, d.y+30, Bold, 26, White, s)
	d.text(margin+(90-TextWidth(Regular, 8, "/ 100"))/2, d.y+43, Regular, 8, White, "/ 100")
	d.text(margin+104, d.y+20, Bold, 12, Black, label)
	d.text(margin+104, d.y+38, Bold, 11, c, strings.ToUpper(level))
	d.y += 60
}

// Col describes one table column; widths are relative weights.
type Col struct {
	Title  string
	Weight float64
	Mono   bool
}

// Table draws a paginated table. A cell may carry a level badge colour by
// returning "level:<name>|<text>" from the caller (see Cell).
func (d *Doc) Table(cols []Col, rows [][]string) {
	total := 0.0
	for _, c := range cols {
		total += c.Weight
	}
	widths := make([]float64, len(cols))
	for i, c := range cols {
		widths[i] = contentW * c.Weight / total
	}
	const pad = 4.0
	const size = 8.0
	lineH := 10.5
	lh := lineH
	header := func() {
		d.ensure(lh + 2*pad + lh) // keep at least one row with the header
		d.rect(margin, d.y, contentW, lh+2*pad, Navy)
		x := margin
		for i, c := range cols {
			d.text(x+pad, d.y+pad+8, Bold, size, White, c.Title)
			x += widths[i]
		}
		d.y += lh + 2*pad
	}
	header()
	for ri, row := range rows {
		cells := make([][]string, len(cols))
		maxLines := 1
		for i := range cols {
			txt := ""
			if i < len(row) {
				txt = row[i]
			}
			f := Regular
			if cols[i].Mono {
				f = Mono
			}
			_, plain := splitCell(txt)
			cells[i] = wrap(f, size, plain, widths[i]-2*pad)
			if len(cells[i]) > maxLines {
				maxLines = len(cells[i])
			}
		}
		// rows taller than a page are cut into slices
		avail := pageH - 2*margin - footerH - 40
		maxRowLines := int(avail / lineH)
		for start := 0; start < maxLines; start += maxRowLines {
			end := start + maxRowLines
			if end > maxLines {
				end = maxLines
			}
			h := float64(end-start)*lh + 2*pad
			if d.y+h > pageH-margin-footerH {
				d.newPage()
				header()
			}
			if ri%2 == 1 {
				d.rect(margin, d.y, contentW, h, Light)
			}
			x := margin
			for i := range cols {
				txt := ""
				if i < len(row) {
					txt = row[i]
				}
				level, _ := splitCell(txt)
				f := Regular
				if cols[i].Mono {
					f = Mono
				}
				for li := start; li < end && li < len(cells[i]); li++ {
					ty := d.y + pad + 8 + float64(li-start)*lh
					if level != "" && li == 0 {
						w := TextWidth(Bold, size, cells[i][li]) + 8
						d.rect(x+pad-3, ty-8, w, 11, LevelColor(level))
						d.text(x+pad+1, ty, Bold, size, White, cells[i][li])
					} else {
						d.text(x+pad, ty, f, size, Black, cells[i][li])
					}
				}
				x += widths[i]
			}
			d.y += h
			d.hline(margin, margin+contentW, d.y, Border)
		}
	}
	d.y += 6
}

// Cell marks a table cell to be drawn as a coloured level badge.
func Cell(level, text string) string { return "\x00" + level + "\x00" + text }

func splitCell(s string) (level, text string) {
	if strings.HasPrefix(s, "\x00") {
		parts := strings.SplitN(s[1:], "\x00", 2)
		if len(parts) == 2 {
			return parts[0], parts[1]
		}
	}
	return "", s
}

// ---- presentation primitives ---------------------------------------------------

// Cover draws a branded cover block and starts the report on a fresh page.
// All strings are encoded and escaped by the existing text writer.
func (d *Doc) Cover(title, subtitle string, meta [][2]string) {
	d.rect(margin, d.y, contentW, 6, Navy)
	d.y += 22
	d.text(margin, d.y+30, Bold, 26, Navy, "OSINTMAP")
	d.text(margin, d.y+46, Regular, 10, Grey, "INTELLIGENCE & EVIDENCE PLATFORM")
	d.y += 70
	for _, l := range wrap(Bold, 17, title, contentW) {
		d.ensure(24)
		d.text(margin, d.y+18, Bold, 17, Navy, l)
		d.y += 24
	}
	d.y += 6
	for _, l := range wrap(Regular, 10, subtitle, contentW) {
		d.ensure(14)
		d.text(margin, d.y+10, Regular, 10, Grey, l)
		d.y += 14
	}
	d.y += 16
	for _, kv := range meta {
		d.KV(kv[0], kv[1])
	}
	d.hline(margin, margin+contentW, d.y+6, Border)
	d.PageBreak()
}

// BarItem is one labelled bar in a PDF bar chart. Value is a real count.
type BarItem struct {
	Label string
	Value int
	Color RGB
}

// BarChart renders a compact, labelled bar chart. It never invents data: an
// empty item list produces an explicit "not available" line.
func (d *Doc) BarChart(title string, items []BarItem) {
	d.Section(title)
	if len(items) == 0 {
		d.Para("Not available in this investigation.")
		return
	}
	max := 0
	for _, it := range items {
		if it.Value > max {
			max = it.Value
		}
	}
	if max <= 0 {
		max = 1
	}
	const labelW, barMax = 140.0, 250.0
	for _, it := range items {
		d.ensure(15)
		label := it.Label
		for TextWidth(Regular, 8, label) > labelW && len(label) > 4 {
			label = label[:len(label)-1]
		}
		d.text(margin, d.y+9, Regular, 8, Black, label)
		w := float64(it.Value) / float64(max) * barMax
		if w > 0.5 {
			d.rect(margin+labelW+6, d.y, w, 9, it.Color)
		}
		d.text(margin+labelW+barMax+12, d.y+9, Bold, 8, Navy, fmt.Sprint(it.Value))
		d.y += 14
	}
	d.y += 5
}

// Callout draws a shaded note box used for caveats and methodology statements.
func (d *Doc) Callout(title, text string) {
	lines := wrap(Regular, 9, text, contentW-20)
	h := 12.0*float64(len(lines)) + 28
	d.ensure(h)
	top := d.y
	d.rect(margin, top, contentW, h, Light)
	d.rect(margin, top, 3, h, Navy)
	d.text(margin+12, top+16, Bold, 9.5, Navy, title)
	for i, l := range lines {
		d.text(margin+12, top+30+float64(i)*12, Regular, 9, Black, l)
	}
	d.y = top + h + 10
}

// ---- serialisation ------------------------------------------------------------

// Bytes finishes the document (adds page footers) and returns the PDF file.
func (d *Doc) Bytes() []byte {
	n := len(d.pages)
	var objs [][]byte
	add := func(b string) int { objs = append(objs, []byte(b)); return len(objs) }

	// reserve fixed object numbers: 1 catalog, 2 pages, 3..5 fonts, 6 info
	add("") // placeholder catalog
	add("") // placeholder pages
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
	add(fmt.Sprintf("<< /Title (%s) /Producer (osintmap) >>", escape(encode(d.Title))))

	var kids []string
	for i, pg := range d.pages {
		save := d.cur
		d.cur = pg
		d.hline(margin, margin+contentW, pageH-margin-footerH+8, Border)
		d.text(margin, pageH-margin-footerH+22, Regular, 8, Grey, d.Footer)
		pn := fmt.Sprintf("Page %d of %d", i+1, n)
		d.text(margin+contentW-TextWidth(Regular, 8, pn), pageH-margin-footerH+22, Regular, 8, Grey, pn)
		d.cur = save

		var zb bytes.Buffer
		zw := zlib.NewWriter(&zb)
		zw.Write(pg.Bytes())
		zw.Close()
		cid := add(fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", zb.Len(), zb.String()))
		pid := add(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Contents %d 0 R /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> >>",
			pageW, pageH, cid))
		kids = append(kids, fmt.Sprintf("%d 0 R", pid))
	}
	objs[0] = []byte("<< /Type /Catalog /Pages 2 0 R >>")
	objs[1] = []byte(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), n))

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n", i+1)
		out.Write(o)
		out.WriteString("\nendobj\n")
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return out.Bytes()
}
