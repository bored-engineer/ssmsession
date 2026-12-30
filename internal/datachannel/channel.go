// Package datachannel implements the reliable, ordered message stream between
// a client and the SSM agent on top of an unreliable [Transport]. It handles
// the handshake, acknowledgement, retransmission, reordering, optional KMS
// encryption and reconnection.
package datachannel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bored-engineer/ssmsession/internal/message"
	"github.com/google/uuid"
)

const (
	// DefaultClientVersion is the session-manager-plugin version reported to
	// the agent. The agent enables features based on it, such as port
	// multiplexing (1.1.70) and separate stderr (1.2.312).
	DefaultClientVersion = "1.3.0.0"

	// maxPayload is the largest Output payload sent in a single message.
	maxPayload = 1024
	// window bounds the unacknowledged messages sent, and the received payloads
	// that wait for Receive.
	window = 1024
	// reorderWindow bounds the messages buffered after a missing one. The agent
	// keeps sending regardless of it, and resends messages one at a time, so
	// dropping them is slow to recover from. The official plugin uses the same.
	reorderWindow = 10000
	// maxAcks bounds the memory used if acknowledgements can't be written.
	maxAcks = 64 * window

	initialRTO   = 200 * time.Millisecond
	maxRTO       = time.Second
	resendTick   = 50 * time.Millisecond
	writeTimeout = 30 * time.Second
	dialTimeout  = 30 * time.Second
	minBackoff   = 100 * time.Millisecond
	maxBackoff   = 5 * time.Second
	// A connection that lived this long resets the reconnect backoff.
	healthyAfter = 10 * time.Second
	// The agent resends the first message at least once per second until it is
	// acknowledged. If only later ones arrive for this long, it already was.
	firstMessageTimeout = 5 * time.Second
)

// verifyAfter are the delays after which a resumed connection that received
// nothing is verified.
var verifyAfter = []time.Duration{2 * time.Second, 10 * time.Second, 30 * time.Second}

var (
	// ErrClosed is returned after [Channel.Close]. It matches [net.ErrClosed].
	ErrClosed = fmt.Errorf("datachannel: %w", net.ErrClosed)
	// ErrUnacknowledged is returned when the agent stops acknowledging
	// messages for longer than [Config.ResendTimeout].
	ErrUnacknowledged = errors.New("datachannel: timed out waiting for acknowledgement")
	// ErrNotFirst is returned if the session already had another client. The
	// agent doesn't repeat what that client has acknowledged.
	ErrNotFirst = errors.New("datachannel: the session already had another client, which can't be replaced")
)

type permanentError struct{ error }

func (e permanentError) Unwrap() error { return e.error }

// Permanent wraps an error returned by [Config.Connect] to stop further
// connection attempts.
func Permanent(err error) error { return permanentError{err} }

// Config configures a [Channel].
type Config struct {
	// Connect opens an authenticated transport. resume is false for the
	// first connection and true once an earlier connection was established.
	// It is retried with backoff unless it returns a [Permanent] error.
	Connect func(ctx context.Context, resume bool) (Transport, error)
	// Verify returns a [Permanent] error if the session no longer exists, other
	// errors are ignored. It is called if a resumed connection stays silent,
	// because the gateway accepts connections to sessions that have just ended
	// without telling the client. It is never called concurrently with Connect.
	Verify func(ctx context.Context) error
	// DataKey generates a 64 byte data key using the agent's KMS key and
	// optional encryption context challenge. If nil, encrypted sessions fail.
	DataKey func(ctx context.Context, keyID, challenge string) (plaintext, ciphertext []byte, err error)
	// ClientVersion defaults to [DefaultClientVersion].
	ClientVersion string
	// Logger defaults to discarding all records. Payloads are never logged.
	Logger *slog.Logger

	// SendInterval is the minimum delay between data messages. It defaults to
	// 1ms, matching the official plugin and agent. Negative disables pacing.
	SendInterval time.Duration
	// PingInterval is the interval of websocket pings. It defaults to 1m.
	PingInterval time.Duration
	// ReconnectTimeout bounds the time spent re-establishing a lost
	// connection. It defaults to 1m.
	ReconnectTimeout time.Duration
	// ResendTimeout bounds the time a message may stay unacknowledged while
	// connected. It defaults to 5m.
	ResendTimeout time.Duration
}

// Handshake is the information negotiated when a channel is opened.
type Handshake struct {
	// AgentVersion is empty if the agent skipped the handshake.
	AgentVersion string
	// SessionType is [message.StandardStream] if the agent skipped the
	// handshake.
	SessionType message.SessionType
	// Properties are the properties of the session document.
	Properties json.RawMessage
	// CustomerMessage is an informational message for the user.
	CustomerMessage string
	// Encrypted reports whether payloads are encrypted with a KMS data key in
	// addition to TLS.
	Encrypted bool
}

type payload struct {
	typ  message.PayloadType
	data []byte
}

type pending struct {
	seq      int64
	id       uuid.UUID
	typ      message.PayloadType
	frame    []byte
	first    time.Time // first transmission on the current transport, zero before it
	last     time.Time // latest transmission
	attempts int
}

// Channel is an open data channel. Its methods may be called concurrently.
type Channel struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	recv    chan payload
	blocked atomic.Bool // the read loop is waiting for Receive
	// Only progress on the ordered stream or pending acknowledgements
	// establishes that a resumed session is active.
	activity atomic.Uint64

	ready     chan struct{} // closed once handshake is final
	handshake Handshake

	sendMu   chan struct{} // serializes new data, replay and retries
	lastSend time.Time     // guarded by sendMu

	mu        sync.Mutex
	transport Transport // nil while disconnected
	nextSeq   int64
	outputEnd int64      // one more than the last sequence number with Output
	noInput   bool       // CloseInput was called
	unacked   []*pending // ordered by seq
	acked     chan struct{}
	cipher    *sessionCipher
	rto       rtoEstimator

	// Owned by the read loop.
	acks         *ackQueue // to the current transport
	expected     int64
	reorder      map[int64]*message.Message
	seen         int64 // one more than the highest sequence number received
	sawHandshake bool
	sawChallenge bool
	isReady      bool

	done   chan struct{}
	once   sync.Once
	err    error // valid once done is closed
	reason string

	// Set by the read loop while the first message is missing, although later
	// ones have arrived. See firstMessageTimeout.
	missedSince time.Time
	missedTimer *time.Timer // only while connected
}

// Open connects and waits for the handshake to complete. ctx only governs
// Open, use [Channel.Close] to release the channel.
func Open(ctx context.Context, cfg Config) (*Channel, error) {
	if cfg.Connect == nil {
		return nil, errors.New("datachannel: Config.Connect is required")
	}
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = DefaultClientVersion
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	setDefault(&cfg.SendInterval, time.Millisecond)
	setDefault(&cfg.PingInterval, time.Minute)
	if cfg.ReconnectTimeout <= 0 {
		cfg.ReconnectTimeout = time.Minute
	}
	if cfg.ResendTimeout <= 0 {
		cfg.ResendTimeout = 5 * time.Minute
	}

	c := &Channel{
		cfg:     cfg,
		recv:    make(chan payload, window),
		ready:   make(chan struct{}),
		sendMu:  make(chan struct{}, 1),
		acked:   make(chan struct{}),
		rto:     newRTOEstimator(),
		reorder: make(map[int64]*message.Message),
		done:    make(chan struct{}),
	}
	c.ctx, c.cancel = context.WithCancel(context.WithoutCancel(ctx))
	c.wg.Go(c.run)

	select {
	case <-c.ready:
		return c, nil
	case <-c.done:
		c.wg.Wait()
		if c.err == io.EOF {
			return nil, fmt.Errorf("datachannel: session closed during handshake: %q", c.reason)
		}
		return nil, c.err
	case <-ctx.Done():
		_ = c.Close()
		return nil, ctx.Err()
	}
}

func setDefault(d *time.Duration, v time.Duration) {
	if *d == 0 {
		*d = v
	}
}

// Handshake returns the negotiated session information.
func (c *Channel) Handshake() Handshake { return c.handshake }

// Done is closed when the channel is no longer usable.
func (c *Channel) Done() <-chan struct{} { return c.done }

// Err returns nil until Done is closed. It then returns [io.EOF] if the
// session was ended by the remote side, [ErrClosed] after Close, or the error
// that broke the channel.
func (c *Channel) Err() error {
	select {
	case <-c.done:
		return c.err
	default:
		return nil
	}
}

// CloseReason returns the message sent by the remote side when it ended the
// session, if any.
func (c *Channel) CloseReason() string {
	select {
	case <-c.done:
		return c.reason
	default:
		return ""
	}
}

// Close releases the channel without ending the session or waiting for
// unacknowledged messages, see [Channel.Flush].
func (c *Channel) Close() error {
	c.finish(ErrClosed, "")
	c.wg.Wait()
	return nil
}

func (c *Channel) finish(err error, reason string) {
	c.once.Do(func() {
		c.err, c.reason = err, reason
		close(c.done)
		c.cancel()
	})
}

// Receive returns the next payload sent by the agent. Payloads that arrived
// before the channel ended are returned before its error. The caller owns the
// returned slice. A caller that stops receiving eventually stalls the agent.
func (c *Channel) Receive(ctx context.Context) (message.PayloadType, []byte, error) {
	select {
	case p, ok := <-c.recv:
		if !ok {
			return 0, nil, c.err
		}
		return p.typ, p.data, nil
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}

// Write sends p as [message.Output] payloads. It implements [io.Writer].
func (c *Channel) Write(p []byte) (n int, err error) {
	for len(p) > 0 {
		chunk := p[:min(len(p), maxPayload)]
		if err := c.Send(context.Background(), message.Output, chunk); err != nil {
			return n, err
		}
		n += len(chunk)
		p = p[len(chunk):]
	}
	return n, nil
}

// CloseInput makes further sends of [message.Output] and [message.Size]
// payloads fail with [ErrClosed]. Payloads that were already queued are still
// delivered, so a later [Channel.Flush] covers everything that was accepted.
func (c *Channel) CloseInput() {
	c.mu.Lock()
	c.noInput = true
	c.mu.Unlock()
}

// SendFlag sends a [message.Flag] payload.
func (c *Channel) SendFlag(ctx context.Context, flag message.FlagValue) error {
	b, err := flag.MarshalBinary()
	if err != nil {
		return err
	}
	return c.Send(ctx, message.Flag, b)
}

// Send queues a single payload for reliable, ordered delivery. It blocks while
// too many messages are unacknowledged. An error of ctx means that the payload
// was not queued. Success does not imply delivery, see [Channel.Flush].
func (c *Channel) Send(ctx context.Context, typ message.PayloadType, data []byte) error {
	// A full window may need a retransmission to make progress. Release
	// sendMu before waiting and recheck the window when we get it back.
	for {
		if err := c.lockSend(ctx); err != nil {
			return err
		}
		c.mu.Lock()
		full := len(c.unacked) >= window
		c.mu.Unlock()
		if !full {
			break
		}
		c.unlockSend()
		if err := c.waitUnacked(ctx, window-1); err != nil {
			return err
		}
	}
	if err := c.pace(ctx); err != nil {
		c.unlockSend()
		return err
	}

	c.mu.Lock()
	// Checked together with queueing the message, so that none is added after
	// CloseInput returned.
	if c.noInput && (typ == message.Output || typ == message.Size) {
		c.mu.Unlock()
		c.unlockSend()
		return ErrClosed
	}
	if err := c.Err(); err != nil {
		c.mu.Unlock()
		c.unlockSend()
		return err
	}
	if c.cipher != nil && typ == message.Output {
		data = c.cipher.seal(data)
	}
	now := time.Now()
	id := uuid.New()
	frame, err := (&message.Message{
		Type:           message.InputStreamData,
		SchemaVersion:  1,
		CreatedDate:    now,
		SequenceNumber: c.nextSeq,
		ID:             id,
		PayloadType:    typ,
		Payload:        data,
	}).MarshalBinary()
	if err != nil {
		c.mu.Unlock()
		c.unlockSend()
		return err
	}
	c.unacked = append(c.unacked, &pending{seq: c.nextSeq, id: id, typ: typ, frame: frame, first: now, last: now})
	c.nextSeq++
	if typ == message.Output {
		c.outputEnd = c.nextSeq
	}
	t := c.transport
	c.mu.Unlock()

	// A failed write is not an error: the message is retransmitted. For the same
	// reason there is no need to wait for a write that outlasts ctx. It is not
	// cancelled, as that would break the connection.
	written := make(chan struct{})
	go func() {
		defer close(written)
		defer c.unlockSend()
		c.writeData(t, frame)
	}()
	select {
	case <-written:
	case <-ctx.Done():
	}
	return nil
}

func (c *Channel) lockSend(ctx context.Context) error {
	select {
	case c.sendMu <- struct{}{}:
		return nil
	case <-c.done:
		return c.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Channel) unlockSend() { <-c.sendMu }

// pace and writeData run under sendMu. Acknowledgements bypass both.
func (c *Channel) pace(ctx context.Context) error {
	if err := c.Err(); err != nil {
		return err
	}
	if wait := time.Until(c.lastSend.Add(c.cfg.SendInterval)); wait > 0 {
		return c.sleep(ctx, wait)
	}
	return ctx.Err()
}

func (c *Channel) writeData(t Transport, frame []byte) {
	c.write(t, frame)
	c.lastSend = time.Now()
}

// PendingOutput reports whether delivery of any user data is still unconfirmed.
// The agent acknowledges messages that arrive out of order, but only processes
// them after all earlier ones, whatever their type. A remote close may legitimately race the ACK for a termination flag.
func (c *Channel) PendingOutput() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.unacked) > 0 && c.unacked[0].seq < c.outputEnd
}

// Flush blocks until the agent acknowledged every message sent so far.
func (c *Channel) Flush(ctx context.Context) error { return c.waitUnacked(ctx, 0) }

func (c *Channel) waitUnacked(ctx context.Context, limit int) error {
	for {
		c.mu.Lock()
		n, acked := len(c.unacked), c.acked
		c.mu.Unlock()
		if err := c.Err(); err != nil {
			return err
		}
		if n <= limit {
			return nil
		}
		select {
		case <-acked:
		case <-c.done:
			return c.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *Channel) sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-c.done:
		return c.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// write sends a frame if connected. On failure it closes the transport, which
// makes the read loop reconnect.
func (c *Channel) write(t Transport, frame []byte) {
	if t == nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.ctx, writeTimeout)
	defer cancel()
	if err := t.Write(ctx, frame); err != nil {
		_ = t.Close()
	}
}

// run owns the transport and the receive side.
func (c *Channel) run() {
	defer close(c.recv)
	var (
		attempt   int
		downSince = time.Now()
		resume    bool
		err       error
	)
	for {
		if c.Err() != nil {
			return
		}
		remaining := time.Until(downSince.Add(c.cfg.ReconnectTimeout))
		if remaining <= 0 {
			if err == nil {
				err = context.DeadlineExceeded
			}
			c.finish(fmt.Errorf("datachannel: giving up after %d connection attempts: %w", attempt, err), "")
			return
		}
		retryCtx, retryCancel := context.WithTimeout(c.ctx, remaining)
		if attempt > 0 {
			backoff := min(minBackoff<<min(attempt-1, 10), maxBackoff)
			if sleepErr := c.sleep(retryCtx, backoff/2+rand.N(backoff/2)); sleepErr != nil {
				retryCancel()
				err = errors.Join(err, sleepErr)
				continue
			}
		}
		attempt++

		ctx, cancel := context.WithTimeout(retryCtx, dialTimeout)
		var t Transport
		t, err = c.cfg.Connect(ctx, resume)
		cancel()
		retryCancel()
		if err == nil {
			connected := time.Now()
			// Frames that don't advance the session, such as duplicates, are
			// also sent by gateways that keep dropping the connection.
			activity := c.activity.Load()
			err = c.serve(t, resume)
			resume = true
			_ = t.Close()
			if c.activity.Load() != activity || time.Since(connected) > min(healthyAfter, c.cfg.ReconnectTimeout) {
				attempt, downSince = 1, time.Now()
			}
		}
		if c.Err() != nil {
			return
		}
		c.cfg.Logger.Debug("data channel disconnected", "error", err, "attempt", attempt)
		if permanent := (permanentError{}); errors.As(err, &permanent) {
			c.finish(fmt.Errorf("datachannel: connecting: %w", err), "")
			return
		}
	}
}

// serve reads from t until it fails or the channel is done.
func (c *Channel) serve(t Transport, resumed bool) error {
	// Hold sendMu until replay finishes so new sends cannot overtake it.
	if err := c.lockSend(c.ctx); err != nil {
		return err
	}
	c.mu.Lock()
	c.transport = t
	for _, p := range c.unacked {
		p.first = time.Time{} // until it is replayed
	}
	missed := slices.Clone(c.unacked)
	c.mu.Unlock()

	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(c.ctx)
	defer func() {
		// The first message can't arrive while disconnected. Another client
		// that reconnects may also be why connections don't last.
		c.stopMissedTimer()
		if !c.missedSince.IsZero() && time.Since(c.missedSince) >= firstMessageTimeout {
			c.finish(ErrNotFirst, "")
		}
		c.mu.Lock()
		c.transport = nil
		c.mu.Unlock()
		cancel()
		_ = t.Close()
		wg.Wait()
	}()
	wg.Go(func() {
		c.replay(ctx, t, missed)
		c.unlockSend()
		c.resendLoop(ctx, t)
	})
	wg.Go(func() { c.expireLoop(ctx) })
	wg.Go(func() { c.pingLoop(ctx, t) })
	if resumed && c.cfg.Verify != nil {
		activity := c.activity.Load()
		wg.Go(func() { c.verifyLoop(ctx, activity) })
	}
	// Acknowledgements are written by another goroutine because reading must
	// never wait for writing: if the peer does the same, both sides deadlock
	// once the socket buffers are full.
	acks := &ackQueue{ready: make(chan struct{}, 1)}
	c.acks = acks
	wg.Go(func() {
		for {
			select {
			case <-acks.ready:
			case <-ctx.Done():
				return
			}
			for _, frame := range acks.take() {
				if ctx.Err() != nil {
					return
				}
				c.write(t, frame)
			}
		}
	})

	for {
		b, err := t.Read(ctx)
		if err != nil {
			return err
		}
		var m message.Message
		if err := m.UnmarshalBinary(b); err != nil {
			c.cfg.Logger.Warn("dropping malformed message", "error", err)
			continue
		}
		if err := c.handle(&m); err != nil {
			c.finish(err, "")
		}
		if err := c.Err(); err != nil {
			return err
		}
	}
}

func (c *Channel) pingLoop(ctx context.Context, t Transport) {
	if c.cfg.PingInterval < 0 {
		return
	}
	ticker := time.NewTicker(c.cfg.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		pctx, cancel := context.WithTimeout(ctx, min(c.cfg.PingInterval, 15*time.Second))
		activity := c.activity.Load()
		err := t.Ping(pctx)
		cancel()
		// A missing pong only means that the connection is dead if the read
		// loop was idle: it may be queued behind data, or not have been read
		// because the consumer is slow.
		if err != nil && ctx.Err() == nil && !c.blocked.Load() && c.activity.Load() == activity {
			c.cfg.Logger.Debug("ping failed", "error", err)
			_ = t.Close()
			return
		}
	}
}

// verifyLoop ends the channel if the session no longer exists. It returns once
// the read loop made progress since activity.
func (c *Channel) verifyLoop(ctx context.Context, activity uint64) {
	for attempt := 0; ; attempt++ {
		delay := verifyAfter[min(attempt, len(verifyAfter)-1)]
		if c.sleep(ctx, delay) != nil || c.activity.Load() != activity {
			return
		}
		vctx, cancel := context.WithTimeout(ctx, dialTimeout)
		err := c.cfg.Verify(vctx)
		cancel()
		if permanent := (permanentError{}); errors.As(err, &permanent) {
			// The last output may have started to arrive in the meantime.
			for c.blocked.Load() || c.activity.Load() != activity {
				activity = c.activity.Load()
				if c.sleep(ctx, verifyAfter[0]) != nil {
					return
				}
			}
			c.finish(err, "")
			return
		}
		// Exhaust the scheduled checks only after a successful verification.
		// Transient API failures leave a silent connection's state unknown.
		if err == nil && attempt >= len(verifyAfter)-1 {
			return
		}
	}
}

// replay starts each message's timeout when it is sent on the new
// transport. An acknowledgement may arrive while waiting for its turn.
func (c *Channel) replay(ctx context.Context, t Transport, missed []*pending) {
	for _, p := range missed {
		if c.pace(ctx) != nil {
			return
		}
		c.mu.Lock()
		if !slices.Contains(c.unacked, p) {
			c.mu.Unlock()
			continue
		}
		now := time.Now()
		p.first, p.last = now, now
		p.attempts++
		c.mu.Unlock()
		c.writeData(t, p.frame)
	}
}

// resendLoop retransmits the oldest unacknowledged message. The receiver
// buffers and acknowledges messages that arrive out of order, so any message
// that is really missing eventually becomes the oldest.
func (c *Channel) resendLoop(ctx context.Context, t Transport) {
	ticker := time.NewTicker(resendTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		// Acknowledgements are not seen while waiting for the consumer.
		c.mu.Lock()
		due := c.retryDue()
		c.mu.Unlock()
		if !due {
			continue
		}
		if c.lockSend(ctx) != nil {
			return
		}
		c.resend(ctx, t)
		c.unlockSend()
	}
}

// expireLoop ends the channel once a message was not acknowledged in time. It
// is separate from sending, which may be waiting for its turn.
func (c *Channel) expireLoop(ctx context.Context) {
	ticker := time.NewTicker(resendTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		c.mu.Lock()
		// Messages are sent in order, so the oldest one expires first.
		expired := !c.blocked.Load() && len(c.unacked) > 0 && !c.unacked[0].first.IsZero() &&
			time.Since(c.unacked[0].first) > c.cfg.ResendTimeout
		c.mu.Unlock()
		if expired {
			c.finish(ErrUnacknowledged, "")
			return
		}
	}
}

// retryDue is called with mu held.
func (c *Channel) retryDue() bool {
	return !c.blocked.Load() && len(c.unacked) > 0 && time.Since(c.unacked[0].last) >= c.rto.timeout
}

func (c *Channel) resend(ctx context.Context, t Transport) {
	if c.pace(ctx) != nil {
		return
	}
	// Recheck after pacing: the oldest message may have been acknowledged.
	c.mu.Lock()
	if !c.retryDue() {
		c.mu.Unlock()
		return
	}
	p := c.unacked[0]
	p.last = time.Now()
	p.attempts++
	c.rto.backoff()
	c.mu.Unlock()
	c.writeData(t, p.frame)
}

func (c *Channel) handle(m *message.Message) error {
	switch m.Type {
	case message.OutputStreamData:
		return c.handleOutput(m)
	case message.Acknowledge:
		// Zero is a valid sequence number. Missing and null fields leave
		// the destination unchanged, so start outside the sequence space.
		ack := message.AcknowledgeContent{SequenceNumber: -1}
		if err := json.Unmarshal(m.Payload, &ack); err != nil {
			c.cfg.Logger.Warn("dropping malformed acknowledgement", "error", err)
			return nil
		}
		if ack.SequenceNumber >= 0 && ack.MessageType == message.InputStreamData && ack.IsSequentialMessage {
			c.handleAck(ack)
		}
	case message.ChannelClosed:
		// Merged commands rely on the close reason to report failures.
		// Only a decodable close message can signal an orderly EOF.
		var closed *message.ChannelClosedContent
		err := json.Unmarshal(m.Payload, &closed)
		end := io.EOF
		switch {
		case err != nil:
			end = fmt.Errorf("datachannel: malformed channel_closed message: %w: %w", err, io.ErrUnexpectedEOF)
		case closed == nil:
			end = fmt.Errorf("datachannel: null channel_closed message: %w", io.ErrUnexpectedEOF)
		case c.seen > c.expected:
			end = fmt.Errorf("datachannel: the session ended without message %d of at least %d: %w", c.expected, c.seen, io.ErrUnexpectedEOF)
		}
		var reason string
		if closed != nil {
			reason = closed.Output
		}
		c.finish(end, reason)
	case message.StartPublication, message.PausePublication:
		// The official plugin ignores these too: retransmission covers
		// messages sent while the agent is away.
	default:
		c.cfg.Logger.Debug("ignoring message", "type", m.Type)
	}
	return nil
}

func (c *Channel) handleAck(ack message.AcknowledgeContent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, p := range c.unacked {
		if p.seq != ack.SequenceNumber {
			continue
		}
		if p.id.String() != ack.MessageID {
			return
		}
		c.activity.Add(1)
		// The round trip of a retransmitted message is ambiguous.
		if p.attempts == 0 {
			c.rto.sample(time.Since(p.last))
		}
		c.unacked = slices.Delete(c.unacked, i, i+1)
		close(c.acked)
		c.acked = make(chan struct{})
		return
	}
}

func (c *Channel) handleOutput(m *message.Message) error {
	if m.SequenceNumber < 0 {
		return nil
	}
	if m.SequenceNumber < math.MaxInt64 {
		c.seen = max(c.seen, m.SequenceNumber+1)
	} else {
		c.seen = math.MaxInt64
	}
	switch ahead := m.SequenceNumber - c.expected; {
	case ahead < 0:
		// A duplicate, the earlier acknowledgement may have been lost.
		c.ack(m)
		return nil
	case ahead > reorderWindow:
		if c.expected == 0 {
			c.expectFirst()
		}
		return nil // the agent will retransmit it
	case ahead > 0:
		c.reorder[m.SequenceNumber] = m
		if c.expected == 0 {
			// This may be the output of a session that another client is using.
			// The agent would never send it to that client once acknowledged.
			c.expectFirst()
			return nil
		}
		c.ack(m)
		return nil
	}
	c.activity.Add(1)
	c.ack(m)
	if c.expected == 0 {
		c.stopMissedTimer()
		c.missedSince = time.Time{}
		for _, later := range c.reorder {
			c.ack(later)
		}
	}
	for ok := true; ok; m, ok = c.reorder[c.expected] {
		delete(c.reorder, m.SequenceNumber)
		c.expected++
		if err := c.process(m); err != nil {
			return err
		}
	}
	return nil
}

// expectFirst is called for messages that arrive before the first one.
func (c *Channel) expectFirst() {
	if c.missedSince.IsZero() {
		c.missedSince = time.Now()
	}
	if c.missedTimer == nil {
		c.missedTimer = time.AfterFunc(firstMessageTimeout, func() { c.finish(ErrNotFirst, "") })
	}
}

func (c *Channel) stopMissedTimer() {
	if c.missedTimer != nil {
		c.missedTimer.Stop()
		c.missedTimer = nil
	}
}

func (c *Channel) ack(m *message.Message) {
	content, err := json.Marshal(message.AcknowledgeContent{
		MessageType:         m.Type,
		MessageID:           m.ID.String(),
		SequenceNumber:      m.SequenceNumber,
		IsSequentialMessage: true,
	})
	if err != nil {
		return
	}
	frame, err := (&message.Message{
		Type:          message.Acknowledge,
		SchemaVersion: 1,
		CreatedDate:   time.Now(),
		Flags:         message.FlagSYN | message.FlagFIN,
		ID:            uuid.New(),
		Payload:       content,
	}).MarshalBinary()
	if err != nil {
		return
	}
	c.acks.add(frame)
}

// ackQueue holds acknowledgements until they are written. The agent resends
// only one message at a time, so dropping many of them would stall the session.
type ackQueue struct {
	ready chan struct{} // has a value if there may be frames

	mu     sync.Mutex
	frames [][]byte
}

func (q *ackQueue) add(frame []byte) {
	q.mu.Lock()
	if len(q.frames) < maxAcks { // otherwise the agent resends the message
		q.frames = append(q.frames, frame)
	}
	q.mu.Unlock()
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

func (q *ackQueue) take() [][]byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	frames := q.frames
	q.frames = nil
	return frames
}

// process handles a stream data message that is in sequence.
func (c *Channel) process(m *message.Message) error {
	switch m.PayloadType {
	case message.HandshakeRequest:
		if c.isReady || c.sawHandshake {
			return nil // the handshake can't be renegotiated
		}
		c.sawHandshake = true
		return c.handleHandshakeRequest(m.Payload)
	case message.EncChallengeRequest:
		if c.isReady || c.sawChallenge {
			return nil
		}
		c.sawChallenge = true
		return c.handleChallenge(m.Payload)
	case message.HandshakeComplete:
		if c.isReady {
			return nil
		}
		var complete message.HandshakeCompletePayload
		if err := json.Unmarshal(m.Payload, &complete); err != nil {
			return fmt.Errorf("datachannel: malformed handshake complete: %w", err)
		}
		if c.handshake.SessionType == "" {
			return errors.New("datachannel: the agent did not report a session type")
		}
		if c.handshake.Encrypted && !c.sawChallenge {
			return errors.New("datachannel: handshake completed without encryption challenge")
		}
		c.handshake.CustomerMessage = complete.CustomerMessage
		c.setReady()
		return nil
	}

	if c.sawHandshake && !c.isReady {
		return nil
	}

	data := m.Payload
	switch m.PayloadType {
	case message.Output, message.StdErr, message.ExitCode:
		if c.cipher != nil {
			var err error
			if data, err = c.cipher.open(data); err != nil {
				return fmt.Errorf("datachannel: decrypting message %d: %w", m.SequenceNumber, err)
			}
		}
	}
	if !c.isReady && !c.sawHandshake {
		// Agents skip the handshake for shells that need no encryption.
		c.handshake.SessionType = message.StandardStream
		c.setReady()
	}
	select {
	case c.recv <- payload{m.PayloadType, data}:
		return nil
	default:
	}
	c.blocked.Store(true)
	select {
	case c.recv <- payload{m.PayloadType, data}:
	case <-c.done:
	}
	// The agent may have acknowledged messages in the meantime, so restart
	// their timeouts before the acknowledgements are read.
	c.mu.Lock()
	for _, p := range c.unacked {
		if !p.first.IsZero() {
			p.first = time.Now()
		}
	}
	c.mu.Unlock()
	c.activity.Add(1)
	c.blocked.Store(false)
	return nil
}

func (c *Channel) setReady() {
	c.isReady = true
	close(c.ready)
}

func (c *Channel) handleHandshakeRequest(b []byte) error {
	var req message.HandshakeRequestPayload
	if err := json.Unmarshal(b, &req); err != nil {
		return fmt.Errorf("datachannel: malformed handshake request: %w", err)
	}
	c.handshake.AgentVersion = req.AgentVersion
	resp := message.HandshakeResponsePayload{
		ClientVersion:          c.cfg.ClientVersion,
		ProcessedClientActions: []message.ProcessedClientAction{},
	}
	var errs []error
	for _, action := range req.RequestedClientActions {
		result := message.ProcessedClientAction{ActionType: action.ActionType, ActionStatus: message.ActionSuccess}
		var err error
		switch action.ActionType {
		case message.ActionSessionType:
			err = c.setSessionType(action.ActionParameters)
		case message.ActionKMSEncryption:
			result.ActionResult, err = c.setupEncryption(action.ActionParameters)
		default:
			result.ActionStatus = message.ActionUnsupported
			err = errors.New("unsupported action")
		}
		if err != nil {
			err = fmt.Errorf("handshake action %s: %w", action.ActionType, err)
			if result.ActionStatus == message.ActionSuccess {
				result.ActionStatus = message.ActionFailed
			}
			result.ActionResult = nil
			result.Error = err.Error()
			resp.Errors = append(resp.Errors, result.Error)
			errs = append(errs, err)
		}
		resp.ProcessedClientActions = append(resp.ProcessedClientActions, result)
	}
	if err := c.sendJSON(message.HandshakeResponse, resp); err != nil {
		return err
	}
	// The agent cancels the session if any action failed.
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("datachannel: %w", err)
	}
	return nil
}

func (c *Channel) setSessionType(params json.RawMessage) error {
	var req message.SessionTypeRequest
	if err := json.Unmarshal(params, &req); err != nil {
		return err
	}
	switch req.SessionType {
	case message.StandardStream, message.InteractiveCommands, message.NonInteractiveCommands, message.Port:
		c.handshake.SessionType, c.handshake.Properties = req.SessionType, req.Properties
		return nil
	default:
		return fmt.Errorf("unknown session type %q", req.SessionType)
	}
}

func (c *Channel) setupEncryption(params json.RawMessage) (any, error) {
	if c.handshake.Encrypted {
		return nil, errors.New("duplicate KMS encryption action")
	}
	if c.cfg.DataKey == nil {
		return nil, errors.New("the session requires KMS encryption but no KMS client is configured")
	}
	var req message.KMSEncryptionRequest
	if err := json.Unmarshal(params, &req); err != nil {
		return nil, err
	}
	plaintext, ciphertext, err := c.cfg.DataKey(c.ctx, req.KMSKeyID, req.Challenge)
	if err != nil {
		return nil, fmt.Errorf("generating data key: %w", err)
	}
	defer clear(plaintext)
	cipher, err := newSessionCipher(plaintext)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.cipher = cipher
	c.mu.Unlock()
	c.handshake.Encrypted = true
	return message.KMSEncryptionResponse{
		KMSCipherTextKey:         ciphertext,
		ChallengeAcknowledgement: req.Challenge != "",
	}, nil
}

// handleChallenge proves possession of the data key.
func (c *Channel) handleChallenge(b []byte) error {
	var challenge message.EncryptionChallenge
	if err := json.Unmarshal(b, &challenge); err != nil {
		return fmt.Errorf("datachannel: malformed encryption challenge: %w", err)
	}
	if c.cipher == nil {
		return errors.New("datachannel: received an encryption challenge without a key")
	}
	plaintext, err := c.cipher.open(challenge.Challenge)
	if err != nil {
		return fmt.Errorf("datachannel: decrypting challenge: %w", err)
	}
	return c.sendJSON(message.EncChallengeResponse, message.EncryptionChallenge{Challenge: c.cipher.seal(plaintext)})
}

func (c *Channel) sendJSON(typ message.PayloadType, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.Send(c.ctx, typ, b)
}

// rtoEstimator computes the retransmission timeout as in RFC 6298, with the
// bounds used by the official plugin.
type rtoEstimator struct {
	srtt, rttvar, timeout time.Duration
}

func newRTOEstimator() rtoEstimator {
	return rtoEstimator{srtt: initialRTO / 2, timeout: initialRTO}
}

func (e *rtoEstimator) sample(rtt time.Duration) {
	e.rttvar += ((e.srtt - rtt).Abs() - e.rttvar) / 4
	e.srtt += (rtt - e.srtt) / 8
	e.timeout = min(e.srtt+max(10*time.Millisecond, 4*e.rttvar), maxRTO)
}

func (e *rtoEstimator) backoff() { e.timeout = min(2*e.timeout, maxRTO) }
