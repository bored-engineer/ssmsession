package ssmsession

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/smithy-go"
	"github.com/bored-engineer/ssmsession/internal/message"
	"github.com/xtaci/smux"
)

// ErrConnectionRefused is returned by connections of a [Forwarder] if the agent
// failed to connect to the destination.
var ErrConnectionRefused = errors.New("ssmsession: the agent could not connect to the destination port")

var (
	// errRemoteClosed is returned by writes to a connection that the
	// destination has closed.
	errRemoteClosed = fmt.Errorf("ssmsession: the destination closed the connection: %w", io.ErrClosedPipe)
	errKeepAlive    = errors.New("no data was received in time")
)

const defaultHalfCloseTimeout = 5 * time.Second

// ForwardInput configures [Client.Forward].
type ForwardInput struct {
	// Target is the managed node, see [ShellInput].
	Target string
	// Host is connected to by the target. If empty, Port is a port on the
	// target itself.
	Host string
	// Port is the destination port.
	Port int
	// DocumentName defaults to AWS-StartPortForwardingSession, or
	// AWS-StartPortForwardingSessionToRemoteHost if Host is set.
	DocumentName string
	// Parameters are additional document parameters. If supplied, portNumber and
	// host must each contain one value matching Port and Host respectively.
	Parameters map[string][]string
	// Reason is recorded in the session history.
	Reason string
	// HalfCloseTimeout is how long [Forwarder.Serve] waits for more output of
	// the destination once the local side has stopped sending. Increase it for
	// clients that do so before a slow response. It defaults to 5 seconds, and
	// connections are closed immediately if it is negative. It has no effect on
	// agents without multiplexing.
	HalfCloseTimeout time.Duration
}

// Forwarder opens connections to a single destination. Multiplexing agents
// share a session. Agents from 2.3.714.0 to 3.0.196.0 use a fresh session
// per Dial and block until the previous connection is closed. For these agents
// ID and Handshake describe the initial protocol negotiation session.
type Forwarder struct {
	*session
	mux   *muxForwarder
	basic *basicForwarder
	// linger is how long Serve waits for output after the end of the input.
	linger time.Duration
	once   sync.Once
	err    error
}

// Forward starts a port forwarding session. It needs agent 2.3.714.0 or later,
// and AWS requires 3.1.1374.0 or later if Host is set. The destination is not contacted
// until the first connection, except by agents without multiplexing.
func (c *Client) Forward(ctx context.Context, in *ForwardInput) (*Forwarder, error) {
	if in == nil {
		return nil, errors.New("ssmsession: ForwardInput is required")
	}
	if in.Port < 1 || in.Port > 65535 {
		return nil, fmt.Errorf("ssmsession: invalid port %d", in.Port)
	}
	document := in.DocumentName
	params := maps.Clone(in.Parameters)
	if err := setParameter(&params, "portNumber", strconv.Itoa(in.Port)); err != nil {
		return nil, err
	}
	if _, supplied := params["host"]; supplied || in.Host != "" {
		if err := setParameter(&params, "host", in.Host); err != nil {
			return nil, err
		}
	}
	if in.Host != "" {
		if document == "" {
			document = documentRemotePort
		}
	} else if document == "" {
		document = documentPort
	}
	// Legacy forwarders retain the request for later Dial calls.
	for k, v := range params {
		params[k] = slices.Clone(v)
	}
	input := startInput(in.Target, document, in.Reason, params)
	s, err := c.startForward(ctx, input, "LocalPortForwarding")
	if err != nil {
		return nil, err
	}
	f := &Forwarder{session: s, linger: cmp.Or(in.HalfCloseTimeout, defaultHalfCloseTimeout)}
	addr := Addr{in.Target, in.Host, in.Port}
	if s.agentNewerThan(versionMux) {
		f.mux, err = newMuxForwarder(s, addr)
		if err != nil {
			return nil, errors.Join(err, s.Close())
		}
	} else {
		// The agent has already connected. The destination may time out before
		// Dial, so discard this connection and its entire output stream.
		if err := s.Close(); err != nil {
			return nil, err
		}
		f.basic = newBasicForwarder(c, addr, input)
		if in.Host == "" && in.DocumentName == "" && len(in.Parameters) == 0 {
			f.basic.sshInput = startInput(in.Target, documentSSH, in.Reason, params)
		}
	}
	return f, nil
}

func (c *Client) startForward(ctx context.Context, input *ssm.StartSessionInput, want string) (*session, error) {
	s, err := c.startPort(ctx, input, want)
	if err != nil {
		return nil, err
	}
	if !s.agentNewerThan(versionDisconnectFlag) {
		return nil, errors.Join(fmt.Errorf("ssmsession: port forwarding needs agent 2.3.714.0 or later, not %q", s.Handshake().AgentVersion), s.Close())
	}
	return s, nil
}

// startPort verifies the wire protocol. SSH uses a raw stream even on
// agents that predate the port forwarding disconnect flag.
func (c *Client) startPort(ctx context.Context, input *ssm.StartSessionInput, want string) (*session, error) {
	s, err := c.start(ctx, input, message.Port)
	if err != nil {
		return nil, err
	}
	// Properties are controlled by the node: they only select the protocol.
	var props struct {
		Type string `json:"type"`
	}
	if raw := s.ch.Handshake().Properties; len(raw) > 0 {
		err = json.Unmarshal(raw, &props)
	}
	switch {
	case err != nil:
		err = fmt.Errorf("ssmsession: invalid port session properties: %w", err)
	case want == "" && props.Type != "":
		err = fmt.Errorf("ssmsession: document %q does not support a raw SSH stream (port type %q)", *input.DocumentName, props.Type)
	case props.Type != want:
		err = fmt.Errorf("ssmsession: document %q does not support port forwarding (port type %q, want %q)", *input.DocumentName, props.Type, want)
	}
	if err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

// Done is closed when the forwarder stops accepting connections.
func (f *Forwarder) Done() <-chan struct{} {
	if f.basic != nil {
		return f.basic.ctx.Done()
	}
	return f.mux.done
}

// Err reports why the forwarder stopped accepting connections.
func (f *Forwarder) Err() error {
	if f.basic != nil {
		if f.basic.ctx.Err() != nil {
			return net.ErrClosed
		}
		return nil
	}
	if err := f.mux.failure(); err != nil {
		return err
	}
	return f.session.Err()
}

// CloseReason returns the remote closure message for a shared session.
func (f *Forwarder) CloseReason() string {
	if f.basic != nil {
		return ""
	}
	return f.session.CloseReason()
}

func (f *Forwarder) closedError() error {
	if f.basic != nil {
		return net.ErrClosed
	}
	if err := f.mux.failure(); err != nil {
		return err
	}
	return f.session.closedError()
}

// Dial opens a connection to the destination. The agent connects
// asynchronously, a failure is reported as [ErrConnectionRefused] by the first
// Read of the connection.
func (f *Forwarder) Dial(ctx context.Context) (net.Conn, error) {
	if f.basic != nil {
		return f.basic.dial(ctx)
	}
	if f.Err() != nil {
		return nil, f.closedError()
	}
	conn, err := f.mux.dial(ctx)
	if err != nil && f.Err() != nil {
		return nil, f.closedError()
	}
	return conn, err
}

// Serve accepts connections from l and forwards each to the destination. It
// always closes l, and returns once ctx is done or the session has ended and
// all forwarded connections are closed. l may be of any type, such as TCP or
// Unix. Temporary errors of l, such as too many open files, are retried.
//
// The destination is not told if the local side only stops sending. Its output
// is still forwarded until it closes the connection or sends nothing for
// [ForwardInput.HalfCloseTimeout]. Agents without multiplexing disconnect it immediately instead, as
// other connections have to wait for it.
func (f *Forwarder) Serve(ctx context.Context, l net.Listener) error {
	linger := f.linger
	if f.basic != nil {
		linger = 0
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	wg.Go(func() {
		select {
		case <-ctx.Done():
		case <-f.Done():
		}
		_ = l.Close()
	})
	var delay time.Duration
	for {
		local, err := l.Accept()
		if temporary := (interface{ Temporary() bool })(nil); errors.As(err, &temporary) && temporary.Temporary() {
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			f.client.opts.Logger.Warn("accepting connection", "session_id", f.id, "error", err, "retry_in", delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
			case <-f.Done():
			}
			continue // Accept fails once l is closed
		}
		delay = 0
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if f.Err() != nil {
				return f.closedError()
			}
			return err
		}
		wg.Go(func() {
			defer local.Close()
			remote, err := f.Dial(ctx)
			if err != nil {
				f.client.opts.Logger.Warn("forwarding connection", "session_id", f.id, "error", err)
				return
			}
			defer remote.Close()
			if err := proxy(ctx, local, remote, linger); err != nil {
				level := slog.LevelWarn
				if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
					level = slog.LevelDebug // local clients do this all the time
				}
				f.client.opts.Logger.Log(ctx, level, "forwarding connection", "session_id", f.id, "error", err)
			}
		})
	}
}

// proxy copies in both directions until the remote side is closed, or the local
// side is and nothing was received for linger. The protocol has no half-close:
// the agent closes the destination as soon as the client stops sending, so
// remote stays open while there may be more output.
func proxy(ctx context.Context, local, remote net.Conn, linger time.Duration) error {
	up, down := make(chan error, 1), make(chan error, 1)
	reader := &lingerReader{conn: remote, timeout: linger}
	go func() {
		_, err := io.Copy(remote, onlyReader{local})
		up <- err
	}()
	go func() {
		_, err := io.Copy(local, onlyReader{reader})
		down <- err
	}()
	var err error
	var upDone, downDone bool
	select {
	case err = <-up:
		upDone = true
		// If the destination closed the connection, its last output may still
		// be buffered.
		if linger <= 0 || err != nil && !errors.Is(err, errRemoteClosed) {
			break
		}
		reader.start()
		select {
		case <-down:
			downDone = true
			// Failing to write is expected if the local side is closed entirely.
			if err == nil {
				err = reader.err
			}
		case <-ctx.Done():
		}
	case err = <-down:
		downDone = true
	case <-ctx.Done():
	}
	_ = local.Close()
	_ = remote.Close()
	if !upDone {
		<-up
	}
	if !downDone {
		<-down
	}
	return err
}

// lingerReader limits the time each Read waits for data after start was called.
type lingerReader struct {
	conn    net.Conn
	timeout time.Duration
	started atomic.Bool
	err     error // other than a timeout or io.EOF, valid once reading has ended
}

func (r *lingerReader) start() {
	r.started.Store(true)
	_ = r.conn.SetReadDeadline(time.Now().Add(r.timeout)) // for the current Read
}

func (r *lingerReader) Read(p []byte) (int, error) {
	if r.started.Load() {
		_ = r.conn.SetReadDeadline(time.Now().Add(r.timeout))
	}
	n, err := r.conn.Read(p)
	if timeout := (net.Error)(nil); err != nil && err != io.EOF && !(errors.As(err, &timeout) && timeout.Timeout()) {
		r.err = err
	}
	return n, err
}

// Close closes all connections and terminates their sessions. It reports
// pending write failures even for connections the caller already closed, unless
// the destination had closed them.
func (f *Forwarder) Close() error {
	f.once.Do(func() {
		if f.basic != nil {
			f.err = f.basic.close()
		} else {
			f.err = errors.Join(f.mux.close(), f.session.Close())
		}
	})
	return f.err
}

// muxForwarder carries many connections with the smux protocol.
type muxForwarder struct {
	s      *session
	addr   Addr
	mux    *smux.Session
	conn   *muxTransport
	closed atomic.Bool

	mu       sync.Mutex
	conns    map[*muxConn]struct{}
	writeErr error // first failure delivering accepted writes
	stopped  bool  // no connection may be added or written to, set before done is closed
	broken   error // set with stopped if smux failed while the session was open

	done chan struct{} // closed once no more connections can be opened
}

func muxConfig(agentVersion string, reconnectTimeout time.Duration) *smux.Config {
	cfg := smux.DefaultConfig()
	// Keep-alives are data and would defeat the idle session timeout.
	cfg.KeepAliveDisabled = newerThan(agentVersion, versionMuxNoKeepAlive)
	// Nothing is received while the session is being resumed. The channel
	// detects dead connections itself.
	cfg.KeepAliveTimeout += max(reconnectTimeout, 0)
	return cfg
}

func newMuxForwarder(s *session, addr Addr) (*muxForwarder, error) {
	f := &muxForwarder{s: s, addr: addr, conns: make(map[*muxConn]struct{}), done: make(chan struct{})}
	var err error
	f.conn = newMuxTransport(s)
	f.mux, err = smux.Client(f.conn, muxConfig(s.Handshake().AgentVersion, s.client.opts.ReconnectTimeout))
	if err != nil {
		return nil, err
	}
	go f.monitor()
	return f, nil
}

// monitor closes done once the session ended or can't be used by smux anymore,
// which may happen on its own.
func (f *muxForwarder) monitor() {
	defer close(f.done)
	failed := make(chan error, 1)
	go func() {
		for {
			// The agent never opens streams, so this waits for a failure.
			stream, err := f.mux.AcceptStream()
			if err != nil {
				failed <- err
				return
			}
			_ = stream.Close()
		}
	}()
	var broken error
	select {
	case <-f.s.Done():
	case err := <-failed:
		if f.closed.Load() {
			<-f.s.Done() // the session is about to be closed too
		} else if f.s.Err() == nil {
			broken = f.brokenError(err)
		}
	}
	f.stop(broken)
}

// stop makes all connections unusable, except for reading what they already
// received. broken is set if smux failed while the session is still open.
func (f *muxForwarder) stop(broken error) {
	f.mu.Lock()
	f.stopped, f.broken = true, broken
	conns := slices.Collect(maps.Keys(f.conns))
	f.mu.Unlock()
	for _, c := range conns {
		_ = c.input.Close()
	}
	if broken != nil {
		// smux would keep sending if only receiving has failed.
		_ = f.mux.Close()
	}
}

func (f *muxForwarder) brokenCause() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.broken
}

// failure returns why smux failed while the session is still open, if it did.
func (f *muxForwarder) failure() error {
	select {
	case <-f.done:
		return f.brokenCause()
	default:
		return nil
	}
}

// brokenError describes a failure of smux.
func (f *muxForwarder) brokenError(err error) error {
	if err == io.ErrClosedPipe {
		err = errKeepAlive // the only reason for smux to close itself
	}
	return fmt.Errorf("ssmsession: multiplexing over session %s failed: %w: %w", f.s.id, err, io.ErrUnexpectedEOF)
}

func (f *muxForwarder) dial(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type result struct {
		conn *muxConn
		err  error
	}
	// OpenStream blocks while the session is stalled and has no context.
	opened := make(chan result, 1)
	go func() {
		stream, state, err := f.conn.open(f.mux)
		if err != nil {
			opened <- result{err: err}
			return
		}
		f.mu.Lock()
		if f.closed.Load() {
			f.mu.Unlock()
			opened <- result{err: net.ErrClosed}
			return // closing the mux releases the stream
		}
		if f.stopped {
			err := f.broken
			f.mu.Unlock()
			if err == nil {
				err = f.s.closedError()
			}
			opened <- result{err: err}
			return
		}
		conn := newMuxConn(f, stream, state)
		f.conns[conn] = struct{}{}
		f.mu.Unlock()
		opened <- result{conn: conn}
	}()
	select {
	case r := <-opened:
		if r.err != nil {
			return nil, r.err
		}
		return r.conn, nil
	case <-ctx.Done():
		go func() {
			if r := <-opened; r.err == nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func (f *muxForwarder) close() error {
	f.mu.Lock()
	f.closed.Store(true)
	conns := slices.Collect(maps.Keys(f.conns))
	f.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	// Hand accepted writes to the session before it is flushed and terminated.
	ctx, cancel := context.WithTimeout(context.Background(), f.s.client.opts.CloseTimeout)
	defer cancel()
	for _, c := range conns {
		select {
		case <-c.sent:
		case <-ctx.Done():
			_ = f.mux.Close()
			return fmt.Errorf("ssmsession: sending pending data: %w", ctx.Err())
		}
	}
	_ = f.mux.Close()
	// The FIN of a connection may still be written. It must not follow the
	// request to terminate the session, which the agent stops reading after.
	f.conn.wait(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writeErr
}

// The header of smux frames: version, command, length and stream ID.
const (
	muxHeaderSize = 8
	muxVersion    = 1
	muxSYN        = 0
	muxFIN        = 1
	muxPSH        = 2
)

// muxStream is what muxTransport knows about a stream. It is guarded by
// muxTransport.mu.
type muxStream struct {
	opened    bool   // OpenStream returned it, so smux accepts frames for it
	abandoned bool   // OpenStream timed out before the SYN was sent
	calls     uint64 // muxTransport.calls when the SYN was sent
	received  bool   // it received data, so the agent has connected
	remoteFIN bool
	localFIN  bool
	refused   bool
}

// muxTransport adapts a session to the byte stream used by smux. It follows the
// frames in both directions because smux drops frames of a stream that arrive
// before OpenStream returns, may send a SYN after OpenStream timed out, and
// because the agent reports failed connections outside of the stream.
type muxTransport struct {
	s *session
	r payloadReader

	writing chan struct{} // held by Write
	closed  chan struct{}
	once    sync.Once

	mu      sync.Mutex
	changed sync.Cond // for muxStream.opened, muxStream.abandoned and closed
	calls   uint64    // number of OpenStream calls so far
	opening map[uint64]struct{}
	streams map[uint32]*muxStream
	// unclaimed are the streams that OpenStream has not returned yet.
	unclaimed map[uint32]*muxStream
	refused   int // ConnectToPortError flags without a stream so far

	// Owned by Read.
	header  []byte // incomplete header
	payload int    // remaining bytes of the current frame
}

func newMuxTransport(s *session) *muxTransport {
	t := &muxTransport{
		s:       s,
		writing: make(chan struct{}, 1),
		closed:  make(chan struct{}),
		opening: make(map[uint64]struct{}),
		streams: make(map[uint32]*muxStream),

		unclaimed: make(map[uint32]*muxStream),
	}
	t.changed.L = &t.mu
	t.r = payloadReader{s: s, onFlag: func(flag message.FlagValue) {
		if flag == message.ConnectToPortError {
			t.mu.Lock()
			t.refused++
			t.mu.Unlock()
		}
	}}
	return t
}

// open opens a stream of mux, which must use t.
func (t *muxTransport) open(mux *smux.Session) (*smux.Stream, *muxStream, error) {
	t.mu.Lock()
	t.calls++
	call := t.calls
	t.opening[call] = struct{}{}
	t.mu.Unlock()
	stream, err := mux.OpenStream()
	t.mu.Lock()
	defer t.mu.Unlock()
	defer t.changed.Broadcast()
	defer t.abandon()
	delete(t.opening, call)
	if err != nil {
		return nil, nil, err
	}
	state := t.streams[stream.ID()] // added by Write
	state.opened = true
	delete(t.unclaimed, stream.ID())
	return stream, state, nil
}

// abandon closes streams that no OpenStream call can return anymore. It doesn't
// tell the ID of a stream that timed out, but a call which began after the SYN
// was sent can't be the one that requested it. It is called with mu held.
func (t *muxTransport) abandon() {
	if len(t.unclaimed) == 0 {
		return
	}
	oldest := t.calls + 1
	for call := range t.opening {
		oldest = min(oldest, call)
	}
	for id, st := range t.unclaimed {
		if st.calls >= oldest {
			continue
		}
		st.abandoned = true
		delete(t.unclaimed, id)
		fin := make([]byte, muxHeaderSize)
		fin[0], fin[1] = muxVersion, muxFIN
		binary.LittleEndian.PutUint32(fin[4:], id)
		// This waits for the write of the SYN, if it is still in progress.
		go func() { _, _ = t.Write(fin) }()
	}
}

func (t *muxTransport) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	for b := p[:n]; len(b) > 0; {
		if t.payload > 0 {
			skip := min(t.payload, len(b))
			t.payload -= skip
			b = b[skip:]
			continue
		}
		take := min(muxHeaderSize-len(t.header), len(b))
		t.header = append(t.header, b[:take]...)
		b = b[take:]
		if len(t.header) == muxHeaderSize {
			ver, cmd := t.header[0], t.header[1]
			length := int(binary.LittleEndian.Uint16(t.header[2:]))
			id := binary.LittleEndian.Uint32(t.header[4:])
			t.payload = length
			if ver == muxVersion {
				t.receiving(cmd, length, id)
			}
			t.header = t.header[:0]
		}
	}
	return n, err
}

// receiving is called before smux sees a frame.
func (t *muxTransport) receiving(cmd byte, length int, id uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.streams[id]
	if st == nil {
		return
	}
	// The agent already has the SYN, so writing it does not depend on reading
	// and OpenStream is about to return, unless it timed out.
	for !st.opened && !st.abandoned && !t.isClosed() {
		t.changed.Wait()
	}
	switch cmd {
	case muxPSH:
		if length > 0 {
			st.received = true
		}
	case muxFIN:
		if st.remoteFIN {
			return
		}
		st.remoteFIN = true
		// The flag doesn't identify its stream, but the agent sends exactly one
		// just before closing a stream that it never sent data on.
		if t.refused > 0 && !st.received {
			t.refused--
			st.refused = true
		}
		t.forget(id, st)
	}
}

// sending is called before a frame is sent and reports whether it should be.
func (t *muxTransport) sending(cmd byte, id uint32) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch cmd {
	case muxSYN:
		if len(t.opening) == 0 {
			return false // OpenStream timed out while this was queued
		}
		st := &muxStream{calls: t.calls}
		t.streams[id], t.unclaimed[id] = st, st
	case muxFIN:
		if st := t.streams[id]; st != nil {
			st.localFIN = true
			t.forget(id, st)
		}
	}
	return true
}

// forget is called with mu held. A stream closed by the client is kept until
// the agent closes it too, as it may still turn out to be refused.
func (t *muxTransport) forget(id uint32, st *muxStream) {
	if st.localFIN && st.remoteFIN {
		delete(t.streams, id)
	}
}

// ended reports whether the agent closed the stream, and if that was because
// it could not connect.
func (t *muxTransport) ended(st *muxStream) (ended, refused bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return st.remoteFIN, st.refused
}

func (t *muxTransport) isClosed() bool {
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}

// Write sends a single frame, as smux never splits or combines them. It
// replaces io.EOF, which smux uses for streams closed by the remote side.
func (t *muxTransport) Write(p []byte) (int, error) {
	select {
	case t.writing <- struct{}{}:
		defer func() { <-t.writing }()
	case <-t.closed:
		return 0, io.ErrClosedPipe
	}
	if t.isClosed() {
		return 0, io.ErrClosedPipe
	}
	if len(p) >= muxHeaderSize && !t.sending(p[1], binary.LittleEndian.Uint32(p[4:])) {
		return len(p), nil
	}
	n, err := t.s.ch.Write(p)
	if err == io.EOF {
		err = t.s.closedError()
	}
	return n, err
}

// Close prevents further writes. It is called by smux and doesn't wait for a
// current Write, which may be blocked for long.
func (t *muxTransport) Close() error {
	t.once.Do(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		close(t.closed)
		t.changed.Broadcast()
	})
	return nil
}

// wait returns once a Write that preceded Close has finished.
func (t *muxTransport) wait(ctx context.Context) {
	select {
	case t.writing <- struct{}{}:
		<-t.writing
	case <-ctx.Done():
	}
}

type muxConn struct {
	*smux.Stream
	f            *muxForwarder
	state        *muxStream
	closed       atomic.Bool
	writer       net.Conn
	input        net.Conn // the other end of writer
	closing      chan struct{}
	readMu       sync.Mutex
	readDeadline time.Time // guarded by mu
	sent         chan struct{}
	mu           sync.Mutex
	writeErr     error
}

func newMuxConn(f *muxForwarder, stream *smux.Stream, state *muxStream) *muxConn {
	writer, input := net.Pipe()
	c := &muxConn{Stream: stream, f: f, state: state, writer: writer, input: input, closing: make(chan struct{}), sent: make(chan struct{})}
	go func() {
		// The pipe owns the write deadlines, including changes during a Write.
		// io.Copy owns its buffer, so a timed-out caller may reuse its input.
		w := &errWriter{w: stream}
		_, _ = io.Copy(w, input)
		// Errors of input only mean that it was closed, nothing was lost.
		err := c.streamWriteError(w.err)
		c.mu.Lock()
		c.writeErr = cmp.Or(err, c.writeErr)
		c.mu.Unlock()
		_ = input.Close()
		// A remote FIN stops writes, but stream.Close also discards unread
		// responses. Only the local caller can release the read side.
		<-c.closing
		f.mu.Lock()
		// The destination may close a connection at any time. As with TCP, that
		// only concerns the user of the connection.
		if err != nil && err != errRemoteClosed && f.writeErr == nil {
			f.writeErr = fmt.Errorf("ssmsession: forwarding data: %w", err)
		}
		delete(f.conns, c)
		f.mu.Unlock()
		close(c.sent)
		// FIN must follow accepted data. It may block while the channel is
		// stalled, so it is sent here instead of blocking the caller's Close.
		_ = stream.Close()
	}()
	return c
}

func (c *muxConn) Read(p []byte) (int, error) {
	// A deadline change wakes only one smux reader. Queued readers will
	// observe the updated deadline when they enter Stream.Read.
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.closed.Load() || c.f.closed.Load() {
		return 0, net.ErrClosed
	}
	// smux checks its deadline only after consuming buffered data.
	c.mu.Lock()
	d := c.readDeadline
	c.mu.Unlock()
	if !d.IsZero() && !time.Now().Before(d) {
		return 0, os.ErrDeadlineExceeded
	}
	n, err := c.Stream.Read(p)
	if err == nil || err == smux.ErrTimeout {
		return n, c.readError(err, false, false)
	}
	// smux may report an error although the last data arrived just before it.
	// Reading again doesn't block, as the error is permanent. If the stream had
	// ended by now, there can't be more data after this.
	ended, refused := c.f.conn.ended(c.state)
	if n == 0 {
		if n, again := c.Stream.Read(p); again == nil {
			return n, nil
		}
	}
	return n, c.readError(err, ended, refused)
}

// readError improves upon a bare EOF. The end of a stream is final, whatever
// happens to the session afterwards.
func (c *muxConn) readError(err error, ended, refused bool) error {
	switch {
	case err == nil:
		return nil
	case c.closed.Load() || c.f.closed.Load():
		return net.ErrClosed
	case err == smux.ErrTimeout:
		return os.ErrDeadlineExceeded
	case refused:
		return ErrConnectionRefused
	case ended:
		return io.EOF
	case err == smux.ErrInvalidProtocol:
		return c.f.brokenError(err)
	case err != io.EOF && err != io.ErrClosedPipe:
		return err
	case c.f.s.Err() != nil:
		return c.f.s.closedError()
	case c.f.mux.IsClosed():
		// Output may be missing, so this must not look like the end of it.
		return c.brokenError(io.ErrClosedPipe)
	}
	return err
}

// brokenError prefers the recorded failure of smux, which closes it.
func (c *muxConn) brokenError(err error) error {
	if cause := c.f.brokenCause(); cause != nil {
		return cause
	}
	return c.f.brokenError(err)
}

// errWriter records the error of w.
type errWriter struct {
	w   io.Writer
	err error
}

func (w *errWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	w.err = err
	return n, err
}

// streamWriteError describes errors of writing to the stream.
func (c *muxConn) streamWriteError(err error) error {
	switch {
	case err == io.EOF:
		return errRemoteClosed
	case err != io.ErrClosedPipe:
		return err
	case c.f.closed.Load():
		return net.ErrClosed
	case c.f.s.Err() != nil:
		return c.f.s.closedError()
	}
	return c.brokenError(err)
}

func (c *muxConn) Write(p []byte) (int, error) {
	if c.closed.Load() || c.f.closed.Load() {
		return 0, net.ErrClosed
	}
	// The pipe would still accept data that the stream can't send anymore.
	if ended, _ := c.f.conn.ended(c.state); ended {
		c.mu.Lock()
		c.writeErr = cmp.Or(c.writeErr, errRemoteClosed) // for Close
		c.mu.Unlock()
		return 0, errRemoteClosed
	}
	n, err := c.writer.Write(p)
	if err != nil && (c.closed.Load() || c.f.closed.Load()) {
		err = net.ErrClosed
	} else if err == io.ErrClosedPipe {
		c.mu.Lock()
		cause := c.writeErr
		c.mu.Unlock()
		if cause == nil {
			cause = c.f.brokenCause()
		}
		if cause == nil && c.f.s.Err() != nil {
			cause = c.f.s.closedError()
		}
		if cause != nil {
			err = cause
		}
	}
	return n, err
}

func (c *muxConn) Close() error {
	c.mu.Lock()
	if c.closed.Swap(true) {
		c.mu.Unlock()
		return net.ErrClosed
	}
	// Wake readers independently of the FIN, which may be queued behind data.
	_ = c.Stream.SetReadDeadline(time.Now())
	err := c.writeErr
	c.mu.Unlock()
	close(c.closing)
	go c.discard()
	return errors.Join(err, c.writer.Close())
}

// discard reads until the stream is closed, which happens once accepted writes
// were sent. Unread data would otherwise fill the receive buffer of smux, which
// can block the acknowledgements that sending depends on.
func (c *muxConn) discard() {
	c.readMu.Lock() // wait for the current Read
	defer c.readMu.Unlock()
	_ = c.Stream.SetReadDeadline(time.Time{})
	_, _ = io.Copy(io.Discard, onlyReader{c.Stream})
}

func (c *muxConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() || c.f.closed.Load() {
		return net.ErrClosed
	}
	c.readDeadline = t
	return c.Stream.SetReadDeadline(t)
}

func (c *muxConn) SetWriteDeadline(t time.Time) error {
	if c.closed.Load() || c.f.closed.Load() {
		return net.ErrClosed
	}
	err := c.writer.SetWriteDeadline(t)
	if err != nil && (c.closed.Load() || c.f.closed.Load()) {
		return net.ErrClosed
	}
	return err
}

func (c *muxConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

// WriteTo hides the method of smux.Stream, which would bypass Read.
func (c *muxConn) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, onlyReader{c}) }

func (c *muxConn) LocalAddr() net.Addr  { return Addr{} }
func (c *muxConn) RemoteAddr() net.Addr { return c.f.addr }

// The basic protocol has no stream IDs. The agent can retransmit output
// after acknowledging DisconnectToPort, so never reuse a data channel.
type basicForwarder struct {
	client *Client
	addr   Addr
	input  *ssm.StartSessionInput
	// sshInput is preferred for connections, if set. With port forwarding
	// documents these agents don't report that the destination closed the
	// connection, and silently reconnect if there is more input. With the SSH
	// document they end the session. It is protected by slot.
	sshInput *ssm.StartSessionInput

	ctx    context.Context
	cancel context.CancelFunc
	slot   chan struct{} // held from session start through connection cleanup
	err    error         // protected by slot
}

func newBasicForwarder(client *Client, addr Addr, input *ssm.StartSessionInput) *basicForwarder {
	ctx, cancel := context.WithCancel(context.Background())
	return &basicForwarder{client: client, addr: addr, input: input, ctx: ctx, cancel: cancel, slot: make(chan struct{}, 1)}
}

func (f *basicForwarder) dial(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case f.slot <- struct{}{}:
	case <-f.ctx.Done():
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if f.ctx.Err() != nil {
		<-f.slot
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(f.ctx, cancel)
	defer stop()
	s, err := f.start(ctx)
	if err != nil {
		<-f.slot
		if f.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		return nil, err
	}
	switch {
	case f.ctx.Err() != nil:
		err = net.ErrClosed
	case ctx.Err() != nil:
		err = ctx.Err()
	case s.agentNewerThan(versionMux):
		err = errors.New("ssmsession: agent now supports multiplexing, restart forwarding")
	}
	if err != nil {
		defer func() { <-f.slot }()
		return nil, errors.Join(err, s.Close())
	}
	c := &basicConn{Conn: newStreamConn(s, f.addr), f: f}
	// Register before publishing c. If Close already started, AfterFunc
	// runs immediately and releases the slot after terminating the session.
	c.stop = context.AfterFunc(f.ctx, c.close)
	return c, nil
}

// start starts the session of a connection. Policies may only allow the port
// forwarding document, which works except for the end of the connection.
func (f *basicForwarder) start(ctx context.Context) (*session, error) {
	if f.sshInput != nil {
		s, err := f.client.startForward(ctx, f.sshInput, "")
		if apiErr := smithy.APIError(nil); !errors.As(err, &apiErr) || apiErr.ErrorCode() != "AccessDeniedException" {
			return s, err
		}
		f.client.opts.Logger.Warn("falling back to a document that does not report closed connections",
			"denied", documentSSH, "document", *f.input.DocumentName, "error", err)
		f.sshInput = nil
	}
	return f.client.startForward(ctx, f.input, "LocalPortForwarding")
}

func (f *basicForwarder) close() error {
	f.cancel()
	f.slot <- struct{}{}
	defer func() { <-f.slot }()
	return f.err
}

type basicConn struct {
	*Conn
	f    *basicForwarder
	stop func() bool
	once sync.Once
	err  error
}

func (c *basicConn) close() {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		if c.f.err == nil {
			c.f.err = c.err
		}
		<-c.f.slot
	})
}

func (c *basicConn) Close() error {
	c.stop()
	c.close()
	return c.err
}
