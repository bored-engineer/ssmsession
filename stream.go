package ssmsession

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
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
	// DocumentName defaults to AWS-StartSSHSession. Custom documents must
	// provide a raw Port session with an empty or omitted type property.
	DocumentName string
	// Parameters are additional document parameters. If supplied, portNumber must
	// contain only the requested port, including the default of 22.
	Parameters map[string][]string
	// Reason is recorded in the session history.
	Reason string
}

// DialSSH connects to the SSH server of a managed node. The connection is a
// plain byte stream, suitable for ssh.NewClientConn or as an OpenSSH
// ProxyCommand.
func (c *Client) DialSSH(ctx context.Context, in *SSHInput) (*Conn, error) {
	if in == nil {
		return nil, errors.New("ssmsession: SSHInput is required")
	}
	port, document := in.Port, in.DocumentName
	if port == 0 {
		port = 22
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("ssmsession: invalid port %d", port)
	}
	if document == "" {
		document = documentSSH
	}
	params := maps.Clone(in.Parameters)
	if err := setParameter(&params, "portNumber", strconv.Itoa(port)); err != nil {
		return nil, err
	}
	s, err := c.startPort(ctx, startInput(in.Target, document, in.Reason, params), "")
	if err != nil {
		return nil, err
	}
	return newStreamConn(s, Addr{Target: in.Target, Port: port}), nil
}

// Conn is a session that carries a single connection. Closing it terminates the
// session.
type Conn struct {
	*session
	reader, writer net.Conn // separate pipes preserve unread output after writes fail
	addr           Addr
	writeErr       error         // valid once sent is closed
	sent           chan struct{} // closed once writes were handed to the session
	once           sync.Once
	err            error

	closed atomic.Bool
}

var _ net.Conn = (*Conn)(nil)

func newStreamConn(s *session, addr Addr) *Conn {
	reader, output := net.Pipe()
	writer, input := net.Pipe()
	c := &Conn{session: s, reader: reader, writer: writer, addr: addr, sent: make(chan struct{})}
	go func() {
		defer close(c.sent)
		defer input.Close()
		_, c.writeErr = io.Copy(onlyWriter{s.ch}, input)
		switch c.writeErr {
		case io.ErrClosedPipe:
			// The session ended while the copy was waiting for another write.
			c.writeErr = nil
		case io.EOF:
			// The session ended before everything was sent.
			c.writeErr = s.closedError()
		}
	}()
	go func() {
		defer output.Close()
		_, _ = io.Copy(output, onlyReader{&payloadReader{s: s}})
	}()
	go func() {
		select {
		case <-s.Done():
			// The output copy may still be waiting for the caller to read.
			_ = input.Close()
		case <-c.sent:
		}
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
	n, err := c.reader.Read(p)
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
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.session.Err() != nil {
		return 0, c.closedError()
	}
	n, err := c.writer.Write(p)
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
		_ = c.reader.Close()
		_ = c.writer.Close()
		// Writes to a pipe return once they are read, wait for the last one to
		// be sent. This can't block for long as the session is closed if the
		// agent doesn't respond.
		ctx, cancel := context.WithTimeout(context.Background(), c.client.opts.CloseTimeout)
		defer cancel()
		c.discardOutput(ctx)
		select {
		case <-c.sent:
			c.err = c.writeErr
		case <-ctx.Done():
			c.err = fmt.Errorf("ssmsession: sending pending data: %w", ctx.Err())
		}
		c.err = errors.Join(c.err, c.session.Close())
	})
	return c.err
}

// LocalAddr returns an empty [Addr].
func (c *Conn) LocalAddr() net.Addr { return Addr{} }

// RemoteAddr returns the [Addr] of the SSH server.
func (c *Conn) RemoteAddr() net.Addr { return c.addr }

// SetDeadline implements [net.Conn].
func (c *Conn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

// SetReadDeadline implements [net.Conn].
func (c *Conn) SetReadDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	err := c.reader.SetReadDeadline(t)
	if err != nil && c.closed.Load() {
		return net.ErrClosed
	}
	return err
}

// SetWriteDeadline implements [net.Conn].
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	err := c.writer.SetWriteDeadline(t)
	if err != nil && c.closed.Load() {
		return net.ErrClosed
	}
	return err
}
