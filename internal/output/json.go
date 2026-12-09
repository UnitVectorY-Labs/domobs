// Package output formats domobs observation reports as structured JSON
// or clean, scannable plain-text Unix output.
package output

import (
	"encoding/json"
	"io"
)

// WriteJSON encodes v as 2-space indented JSON with a trailing newline.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
