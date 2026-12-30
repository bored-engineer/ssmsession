package main

import (
	"errors"
	"fmt"
	"io"
)

// errDisconnected is returned by escapeReader once the user asks to disconnect.
var errDisconnected = errors.New("disconnected")

const escapeUsage = "escape character for terminals, recognized at the start of a line (~. disconnects, ~? shows help), or \"none\""

// parseEscapeChar returns zero if escapes are disabled.
func parseEscapeChar(s string) (byte, error) {
	if s == "none" {
		return 0, nil
	}
	if len(s) != 1 || s[0] <= ' ' || s[0] > '~' || s[0] == '.' || s[0] == '?' {
		return 0, fmt.Errorf("invalid --escape-char %q: must be \"none\" or a single printable ASCII character other than '.' and '?'", s)
	}
	return s[0], nil
}

// escapeReader handles escapes typed at the start of a line, like OpenSSH. In raw
// mode, keys such as Ctrl-C can't be used to leave a remote side that hangs.
type escapeReader struct {
	r    io.Reader
	char byte
	help func()

	midLine bool // the zero value is the start of a line
	escaped bool // char was read, but not what follows it
	buf     []byte
	out     []byte // not returned yet
	err     error  // returned after out
}

func (e *escapeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if e.buf == nil {
		e.buf = make([]byte, 1024)
	}
	for len(e.out) == 0 {
		if e.err != nil {
			return 0, e.err
		}
		n, err := e.r.Read(e.buf)
		e.err = err
		e.filter(e.buf[:n])
		if e.err != nil && e.err != errDisconnected && e.escaped {
			e.escaped = false
			e.out = append(e.out, e.char)
		}
	}
	n := copy(p, e.out)
	e.out = e.out[n:]
	return n, nil
}

func (e *escapeReader) filter(in []byte) {
	for _, b := range in {
		if e.escaped {
			e.escaped = false
			switch b {
			case '.':
				e.err = errDisconnected
				return
			case '?':
				e.help()
				continue // still at the start of the line
			case e.char:
			default:
				e.out = append(e.out, e.char)
			}
		} else if b == e.char && !e.midLine {
			e.escaped = true
			continue
		}
		e.out = append(e.out, b)
		e.midLine = b != '\r' && b != '\n'
	}
}

// ctrlZReader restores the Ctrl-Z that package os reports as the end of the input
// of a Windows console. There is no other cause for it in raw mode.
type ctrlZReader struct{ r io.Reader }

func (c ctrlZReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n == 0 && err == io.EOF && len(p) > 0 {
		p[0] = 0x1a
		return 1, nil
	}
	return n, err
}

func escapeHelp(w io.Writer, char byte) {
	fmt.Fprintf(w, "\r\nSupported escapes, only recognized at the start of a line:\r\n"+
		"  %[1]c.  disconnect\r\n"+
		"  %[1]c?  show this message\r\n"+
		"  %[1]c%[1]c  send %[1]c\r\n", char)
}
