package common

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// DecodeJSON decodes a JSON document into generic values, keeping numbers
// exact, and returns the line of every value keyed by JSON pointer.
func DecodeJSON(data []byte) (any, map[string]int, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, nil, fmt.Errorf("parsing JSON: %w", err)
	}
	return v, JSONLines(data), nil
}

// JSONLines maps the JSON pointer of every value in data to its line,
// computed with json.Decoder.InputOffset.
func JSONLines(data []byte) map[string]int {
	lines := map[string]int{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func(path string, depth int) error
	walk = func(path string, depth int) error {
		if depth > 200 {
			return fmt.Errorf("JSON nested too deeply")
		}
		off := skipSep(data, int(dec.InputOffset()))
		lines[path] = lineAt(data, off)
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := kt.(string)
				if err := walk(path+"/"+EscapePointer(key), depth+1); err != nil {
					return err
				}
			}
		case '[':
			for i := 0; dec.More(); i++ {
				if err := walk(path+"/"+strconv.Itoa(i), depth+1); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	_ = walk("", 0)
	return lines
}

// EscapePointer escapes a JSON pointer segment.
func EscapePointer(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

func skipSep(data []byte, off int) int {
	for off < len(data) {
		switch data[off] {
		case ' ', '\t', '\r', '\n', ':', ',':
			off++
		default:
			return off
		}
	}
	return off
}

func lineAt(data []byte, off int) int {
	if off > len(data) {
		off = len(data)
	}
	return bytes.Count(data[:off], []byte{'\n'}) + 1
}

// LineOf returns the line for a JSON pointer, falling back to the nearest
// recorded ancestor, then to 1.
func LineOf(lines map[string]int, ptr string) int {
	for {
		if l, ok := lines[ptr]; ok {
			return l
		}
		i := strings.LastIndexByte(ptr, '/')
		if i < 0 {
			return 1
		}
		ptr = ptr[:i]
	}
}

// Canonical returns canonical JSON: sorted map keys and no insignificant
// whitespace.
func Canonical(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return []byte("null")
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// ShortHash returns the first 8 hex characters of the SHA-256 of b.
func ShortHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:8]
}

// AsMap returns v as a map, or nil.
func AsMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// AsString returns v as a string, or "".
func AsString(v any) string {
	s, _ := v.(string)
	return s
}

// AsStrings returns v as a string slice, accepting a single string too.
func AsStrings(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			switch s := x.(type) {
			case string:
				out = append(out, s)
			case json.Number:
				out = append(out, s.String())
			default:
				out = append(out, fmt.Sprint(s))
			}
		}
		return out
	case []string:
		return t
	}
	return nil
}

// AsStringMap returns v as a map of strings, formatting other scalars.
func AsStringMap(v any) map[string]string {
	m := AsMap(v)
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, x := range m {
		switch s := x.(type) {
		case string:
			out[k] = s
		case nil:
			out[k] = ""
		default:
			out[k] = fmt.Sprint(s)
		}
	}
	return out
}

// AsBool returns v as a bool.
func AsBool(v any) bool {
	b, _ := v.(bool)
	return b
}
