package ssh

import (
	"strings"
	"sync"
	"unicode/utf8"
)

// cappedWriter accumulates UTF-8 text up to maxChars runes, counting dropped runes.
type cappedWriter struct {
	mu       sync.Mutex
	maxChars int
	buf      strings.Builder
	count    int
	dropped  int
	pending  []byte
}

func newCappedWriter(maxChars int) *cappedWriter {
	return &cappedWriter{maxChars: maxChars}
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	data := append(w.pending, p...)
	w.pending = nil

	for len(data) > 0 {
		if !utf8.FullRune(data) && len(data) < utf8.UTFMax {
			w.pending = append(w.pending[:0], data...)
			break
		}
		r, size := utf8.DecodeRune(data)
		data = data[size:]
		if w.count < w.maxChars {
			w.buf.WriteRune(r)
			w.count++
		} else {
			w.dropped++
		}
	}
	return len(p), nil
}

func (w *cappedWriter) Finish() (string, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for len(w.pending) > 0 {
		r, size := utf8.DecodeRune(w.pending)
		w.pending = w.pending[size:]
		if w.count < w.maxChars {
			w.buf.WriteRune(r)
			w.count++
		} else {
			w.dropped++
		}
	}
	return w.buf.String(), w.dropped
}
