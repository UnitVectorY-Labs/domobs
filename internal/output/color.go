package output

import (
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/UnitVectorY-Labs/domobs/internal/model"
	"golang.org/x/term"
)

// ANSI escape codes matching ghorgsync conventions.
const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
	ansiDim    = "\033[90m"
)

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// ShouldColorWriter reports whether ANSI color output should be enabled for w.
// It honors the NO_COLOR environment variable (https://no-color.org/) and
// returns true only when w is an *os.File attached to a terminal.
func ShouldColorWriter(w io.Writer) bool {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

// StripANSI removes all ANSI SGR escape sequences from s.
func StripANSI(s string) string {
	return ansiEscapeRe.ReplaceAllString(s, "")
}

// visibleWidth returns the display width of s in runes after stripping ANSI codes.
func visibleWidth(s string) int {
	return utf8.RuneCountInString(StripANSI(s))
}

// Palette renders styled terminal text when Enabled is true, or plain text when false.
type Palette struct {
	Enabled bool
}

func (p Palette) wrap(code, s string) string {
	if !p.Enabled || s == "" {
		return s
	}
	return code + s + ansiReset
}

// Bold renders s in bold.
func (p Palette) Bold(s string) string { return p.wrap(ansiBold, s) }

// Dim renders s in dim/gray.
func (p Palette) Dim(s string) string { return p.wrap(ansiDim, s) }

// Green renders s in green.
func (p Palette) Green(s string) string { return p.wrap(ansiGreen, s) }

// Yellow renders s in yellow.
func (p Palette) Yellow(s string) string { return p.wrap(ansiYellow, s) }

// Red renders s in red.
func (p Palette) Red(s string) string { return p.wrap(ansiRed, s) }

// Cyan renders s in cyan.
func (p Palette) Cyan(s string) string { return p.wrap(ansiCyan, s) }

// Check returns a green checkmark for true or a red cross for false.
func (p Palette) Check(ok bool) string {
	if ok {
		return p.Green("✓")
	}
	return p.Red("✗")
}

// Severity renders a compact color-coded severity badge such as [HIGH] or [INFO].
func (p Palette) Severity(sev model.Severity) string {
	badge := "[" + strings.ToUpper(string(sev)) + "]"
	switch sev {
	case model.SeverityCritical, model.SeverityHigh:
		return p.Red(badge)
	case model.SeverityMedium, model.SeverityLow:
		return p.Yellow(badge)
	case model.SeverityInfo:
		return p.Cyan(badge)
	default:
		return p.Dim(badge)
	}
}

// Status renders a normalized status token with a visual symbol and semantic color.
func (p Palette) Status(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(model.ProbeSupported):
		return p.Green("✓ Supported")
	case string(model.ProbeUnsupported):
		return p.Dim("✗ Unsupported")
	case string(model.ProbeInconclusive):
		return p.Yellow("? Inconclusive")
	case string(model.CriterionMeets):
		return p.Green("✓ Meets")
	case string(model.CriterionPartiallyMeets):
		return p.Yellow("~ Partial")
	case string(model.CriterionDoesNotMeet):
		return p.Red("✗ Fail")
	case string(model.CriterionUnableToDetermine):
		return p.Yellow("? Unknown")
	case string(model.CriterionNotApplicable):
		return p.Dim("- N/A")
	default:
		return s
	}
}
