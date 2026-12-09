package output

import (
	"io"
	"strings"
)

// Table renders clean, aligned ASCII tables that ignore ANSI escape codes
// when computing column widths.
type Table struct {
	Headers []string
	Rows    [][]string
	Indent  string
	Gap     int
	Palette Palette
}

// NewTable constructs a Table with standard 2-space indentation and 2-space column gaps.
func NewTable(p Palette, headers ...string) *Table {
	return &Table{
		Headers: headers,
		Indent:  "  ",
		Gap:     2,
		Palette: p,
	}
}

// AddRow appends a row of cells to the table.
func (t *Table) AddRow(cells ...string) {
	t.Rows = append(t.Rows, cells)
}

// Render writes the aligned table to w.
func (t *Table) Render(w io.Writer) error {
	cols := len(t.Headers)
	for _, row := range t.Rows {
		if len(row) > cols {
			cols = len(row)
		}
	}
	if cols == 0 {
		return nil
	}

	widths := make([]int, cols)
	for i, h := range t.Headers {
		if w := visibleWidth(h); w > widths[i] {
			widths[i] = w
		}
	}
	for _, row := range t.Rows {
		for i, cell := range row {
			if w := visibleWidth(cell); w > widths[i] {
				widths[i] = w
			}
		}
	}

	gap := t.Gap
	if gap <= 0 {
		gap = 2
	}
	sep := strings.Repeat(" ", gap)

	var sb strings.Builder
	writeRow := func(cells []string, dimHeader bool) {
		// Trim trailing empty cells so we never emit trailing whitespace.
		lastNonEmpty := len(cells) - 1
		for lastNonEmpty >= 0 && StripANSI(cells[lastNonEmpty]) == "" {
			lastNonEmpty--
		}
		if lastNonEmpty < 0 {
			return
		}
		sb.WriteString(t.Indent)
		for i := 0; i <= lastNonEmpty; i++ {
			cell := cells[i]
			rendered := cell
			if dimHeader {
				rendered = t.Palette.Dim(cell)
			}
			sb.WriteString(rendered)
			if i < lastNonEmpty {
				pad := widths[i] - visibleWidth(cell)
				if pad > 0 {
					sb.WriteString(strings.Repeat(" ", pad))
				}
				sb.WriteString(sep)
			}
		}
		sb.WriteByte('\n')
	}

	if len(t.Headers) > 0 {
		writeRow(t.Headers, true)
	}
	for _, row := range t.Rows {
		writeRow(row, false)
	}

	_, err := io.WriteString(w, sb.String())
	return err
}
