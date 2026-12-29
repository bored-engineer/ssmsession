package ssmsession

import (
	"context"
	"io"
	"maps"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bored-engineer/ssmsession/internal/message"
)

// Addr is the address of a connection tunnelled through a session.
type Addr struct {
	Target string
	// Host is empty for ports on the target itself.
	Host string
	Port int
}

// Network returns "ssm".
func (Addr) Network() string { return "ssm" }

// String returns target:port, or target/host:port for remote hosts.
func (a Addr) String() string {
	port := strconv.Itoa(a.Port)
	if a.Host != "" {
		return a.Target + "/" + net.JoinHostPort(a.Host, port)
	}
	return a.Target + ":" + port
}

// SSHInput configures [Client.DialSSH].
type SSHInput struct {
	// Target is the managed node, see [ShellInput].
	Target string
	// Port defaults to 22.
	Port int
	// DocumentName defaults to AWS-StartSSHSession.
	DocumentName string
	// Parameters are additional document parameters.
	Parameters map[string][]string
	// Reason is recorded in the session history.
	Reason string
}

// DialSSH connects to the SSH server of a managed node. The connection is a
// plain byte stream, suitable for ssh.NewClientConn or as an OpenSSH
// ProxyCommand.
func (c *Client) DialSSH(ctx context.Context, in *SSHInput) (*Conn, error) {
	port, document := in.Port, in.DocumentName
	if port == 0 {
		port = 22
	}
	if document == "" {
		document = documentSSH
	}
	params := withParameter(maps.Clone(in.Parameters), "portNumber", strconv.Itoa(port))
	s, err := c.start(ctx, startInput(in.Target, document, in.Reason, params), message.Port)
	if err != nil {
		return nil, err
	}
	return newStreamConn(s, Addr{Target: in.Target, Port: port}), nil
}

// Conn is a session that carries a single connection. Closing it terminates the
// session.
type Conn struct {
	*session
	pipe net.Conn // provides the deadline support
	addr Addr
	sent chan struct{} // closed once writes were handed to the session
	once sync.Once
	err  error

	closed atomic.Bool
}

var _ net.Conn = (*Conn)(nil)

func newStreamConn(s *session, addr Addr) *Conn {
	outer, inner := net.Pipe()
	c := &Conn{session: s, pipe: outer, addr: addr, sent: make(chan struct{})}
	go func() {
		defer close(c.sent)
		_, _ = io.Copy(onlyWriter{s.ch}, inner)
	}()
	go func() {
		_, _ = io.Copy(inner, onlyReader{&payloadReader{s: s}})
		// Unblocks both directions.
		_ = inner.Close()
	}()
	return c
}

// Hide optional methods from io.Copy.
type (
	onlyReader struct{ io.Reader }
	onlyWriter struct{ io.Writer }
)

// Read implements [net.Conn].
func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.pipe.Read(p)
	switch {
	case err != nil && c.closed.Load():
		err = net.ErrClosed
	case err == io.EOF:
		err = c.eofError()
	}
	return n, err
}

// Write implements [net.Conn].
func (c *Conn) Write(p []byte) (int, error) {
	n, err := c.pipe.Write(p)
	switch {
	case err != nil && c.closed.Load():
		err = net.ErrClosed
	case err == io.ErrClosedPipe && c.session.Err() != nil:
		err = c.closedError()
	}
	return n, err
}

// eofError distinguishes an orderly end of the stream from a failure.
func (c *Conn) eofError() error {
	if err := c.session.Err(); err != nil && err != io.EOF || c.CloseReason() != "" {
		return c.closedError()
	}
	return io.EOF
}

// Close delivers pending data and terminates the session.
func (c *Conn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		_ = c.pipe.Close()
		// Writes to a pipe return once they are read, wait for the last one to
		// be sent. This can't block for long as the session is closed if the
		// agent doesn't respond.
		ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		select {
		case <-c.sent:
		case <-c.Done():
		case <-ctx.Done():
		}
		c.err = c.session.Close()
	})
	return c.err
}

// LocalAddr returns an empty [Addr].
func (c *Conn) LocalAddr() net.Addr { return Addr{} }

// RemoteAddr returns the [Addr] of the SSH server.
func (c *Conn) RemoteAddr() net.Addr { return c.addr }

// SetDeadline implements [net.Conn].
func (c *Conn) SetDeadline(t time.Time) error { return c.pipe.SetDeadline(t) }

// SetReadDeadline implements [net.Conn].
func (c *Conn) SetReadDeadline(t time.Time) error { return c.pipe.SetReadDeadline(t) }

// SetWriteDeadline implements [net.Conn].
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.pipe.SetWriteDeadline(t) }
