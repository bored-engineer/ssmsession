package ssmsession

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"strconv"
	"sync"

	"github.com/bored-engineer/go-ssm/message"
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
// ProxyCommand. Closing it terminates the session.
func (c *Client) DialSSH(ctx context.Context, in *SSHInput) (net.Conn, error) {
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

// streamConn is a session carrying a single connection. [net.Pipe] provides
// the deadline support.
type streamConn struct {
	net.Conn
	s    *Session
	addr Addr
	sent chan struct{} // closed once writes were handed to the session
	once sync.Once
	err  error
}

func newStreamConn(s *Session, addr Addr) *streamConn {
	outer, inner := net.Pipe()
	c := &streamConn{Conn: outer, s: s, addr: addr, sent: make(chan struct{})}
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

func (c *streamConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		return n, c.eofError()
	}
	return n, err
}

func (c *streamConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if errors.Is(err, io.ErrClosedPipe) && c.s.Err() != nil {
		return n, c.s.closedError()
	}
	return n, err
}

// eofError distinguishes an orderly end of the stream from a failure.
func (c *streamConn) eofError() error {
	if err := c.s.Err(); err != nil && err != io.EOF || c.s.CloseReason() != "" {
		return c.s.closedError()
	}
	return io.EOF
}

func (c *streamConn) Close() error {
	c.once.Do(func() {
		_ = c.Conn.Close()
		// Writes to a pipe return once they are read, wait for the last one to
		// be sent. This can't block for long as the session is closed if the
		// agent doesn't respond.
		ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
		defer cancel()
		select {
		case <-c.sent:
		case <-c.s.Done():
		case <-ctx.Done():
		}
		c.err = c.s.Close()
	})
	return c.err
}

func (c *streamConn) LocalAddr() net.Addr  { return Addr{} }
func (c *streamConn) RemoteAddr() net.Addr { return c.addr }
