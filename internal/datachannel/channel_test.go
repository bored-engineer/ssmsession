package datachannel_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/bored-engineer/ssmsession/internal/datachannel"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
	"github.com/bored-engineer/ssmsession/internal/message"
)

func open(t *testing.T, configure func(*fakessm.Server), cfg datachannel.Config) (*fakessm.Server, *datachannel.Channel) {
	t.Helper()
	return openWrapped(t, configure, cfg, func(t datachannel.Transport) datachannel.Transport { return t })
}

func openWrapped(t *testing.T, configure func(*fakessm.Server), cfg datachannel.Config, wrap func(datachannel.Transport) datachannel.Transport) (*fakessm.Server, *datachannel.Channel) {
	t.Helper()
	srv := fakessm.New()
	t.Cleanup(srv.Close)
	srv.Handler = fakessm.Echo
	if configure != nil {
		configure(srv)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := srv.StartSession(ctx, &ssm.StartSessionInput{Target: aws.String("i-1")})
	if err != nil {
		t.Fatal(err)
	}
	url, token := *out.StreamUrl, *out.TokenValue
	cfg.Connect = func(ctx context.Context, resume bool) (datachannel.Transport, error) {
		if resume {
			out, err := srv.ResumeSession(ctx, &ssm.ResumeSessionInput{SessionId: out.SessionId})
			if err != nil {
				return nil, err
			}
			url, token = *out.StreamUrl, *out.TokenValue
		}
		transport, err := datachannel.DialWebsocket(ctx, datachannel.WebsocketConfig{URL: url, Token: token, ClientID: "client"})
		if err != nil {
			return nil, err
		}
		return wrap(transport), nil
	}
	ch, err := datachannel.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ch.Close() })
	return srv, ch
}

func echo(t *testing.T, ch *datachannel.Channel, size int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	want := bytes.Repeat([]byte("abcdefghijklmnopqrstuvwxyz\n"), size/27+1)[:size]
	go ch.Write(want)
	var got []byte
	for len(got) < size {
		_, b, err := ch.Receive(ctx)
		if err != nil {
			t.Fatalf("after %d of %d bytes: %v", len(got), size, err)
		}
		got = append(got, b...)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("data was corrupted")
	}
	if err := ch.Flush(ctx); err != nil {
		t.Errorf("Flush = %v", err)
	}
}

// faults drops, duplicates and delays frames.
func faults(seed uint64) func([]byte) [][]byte {
	var (
		mu   sync.Mutex
		rng  = rand.New(rand.NewPCG(seed, 0))
		held []byte
	)
	return func(b []byte) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		out := [][]byte{b}
		switch n := rng.IntN(100); {
		case n < 5:
			out = nil
		case n < 10:
			out = [][]byte{b, b}
		case n < 20 && held == nil:
			held, out = b, nil
		}
		if held != nil && len(out) > 0 && rng.IntN(3) == 0 {
			out, held = append(out, held), nil
		}
		return out
	}
}

func TestUnreliableTransport(t *testing.T) {
	for seed := range uint64(4) {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			_, ch := open(t, func(s *fakessm.Server) {
				s.ToClient, s.ToAgent = faults(seed), faults(seed+100)
			}, datachannel.Config{SendInterval: -1})
			echo(t, ch, 60_000)
		})
	}
}

func TestResendsUntilAccepted(t *testing.T) {
	t.Parallel()
	srv, ch := open(t, nil, datachannel.Config{})
	srv.Agent().SetRefuse(true)
	time.AfterFunc(400*time.Millisecond, func() { srv.Agent().SetRefuse(false) })
	echo(t, ch, 3000)
}

func TestResendTimeout(t *testing.T) {
	t.Parallel()
	srv, ch := open(t, nil, datachannel.Config{ResendTimeout: 300 * time.Millisecond})
	srv.Agent().SetRefuse(true)
	if _, err := ch.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ch.Receive(t.Context()); !errors.Is(err, datachannel.ErrUnacknowledged) {
		t.Errorf("Receive = %v", err)
	}
}

func TestFlushWaitsForAck(t *testing.T) {
	t.Parallel()
	srv, ch := open(t, nil, datachannel.Config{SendInterval: -1})
	srv.Agent().SetRefuse(true)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if err := ch.Send(ctx, message.Output, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := ch.Flush(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Flush = %v", err)
	}
}

func TestSlowConsumer(t *testing.T) {
	t.Parallel()
	const n = 5000 // several times the receive window
	_, ch := open(t, func(s *fakessm.Server) {
		s.Handler = func(ctx context.Context, a *fakessm.Agent) string {
			for range n {
				a.Send(message.Output, []byte("0123456789"))
			}
			return "done"
		}
	}, datachannel.Config{PingInterval: 200 * time.Millisecond})
	time.Sleep(500 * time.Millisecond)
	total := 0
	for {
		_, b, err := ch.Receive(t.Context())
		if err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		total += len(b)
	}
	if total != n*10 || ch.CloseReason() != "done" {
		t.Errorf("received %d bytes, reason %q", total, ch.CloseReason())
	}
}

// stallingTransport blocks writes from when stall is closed until release is.
type stallingTransport struct {
	datachannel.Transport
	stall, release chan struct{}
}

func (t *stallingTransport) Write(ctx context.Context, b []byte) error {
	select {
	case <-t.stall:
		select {
		case <-t.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	default:
	}
	return t.Transport.Write(ctx, b)
}

func TestSlowAcknowledgements(t *testing.T) {
	t.Parallel()
	const n = 3000 // several times the receive window
	stall, release := make(chan struct{}), make(chan struct{})
	var acks atomic.Int64
	_, ch := openWrapped(t, func(s *fakessm.Server) {
		s.ToAgent = func(b []byte) [][]byte {
			var m message.Message
			if m.UnmarshalBinary(b) == nil && m.Type == message.Acknowledge {
				acks.Add(1)
			}
			return [][]byte{b}
		}
		s.Handler = func(ctx context.Context, a *fakessm.Agent) string {
			<-stall
			for range n {
				a.Send(message.Output, []byte("x"))
			}
			return "done"
		}
	}, datachannel.Config{}, func(t datachannel.Transport) datachannel.Transport {
		return &stallingTransport{t, stall, release}
	})
	close(stall)
	for total := 0; total < n; {
		_, b, err := ch.Receive(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		total += len(b)
	}
	close(release)
	if _, _, err := ch.Receive(t.Context()); err != io.EOF {
		t.Errorf("Receive = %v", err)
	}
	// The agent resends unacknowledged messages one by one, which is slow.
	if got := acks.Load(); got < n {
		t.Errorf("%d of %d messages acknowledged", got, n)
	}
}

func TestLostMessage(t *testing.T) {
	const lost = 20
	for name, tc := range map[string]struct {
		n int64
		// drop reports whether to drop the lost message, given the highest
		// sequence number sent so far.
		drop func(sent int64) bool
		want error
	}{
		"recovered": {5000, func(sent int64) bool { return sent < 4999 }, io.EOF},
		// The agent ends the session if messages stay unacknowledged for 2s.
		"never recovered":                      {50, func(int64) bool { return true }, io.ErrUnexpectedEOF},
		"recovered after exceeding the buffer": {12000, func(sent int64) bool { return sent < 11999 }, io.ErrUnexpectedEOF},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, ch := open(t, func(s *fakessm.Server) {
				s.SkipHandshake = true
				var sent int64
				s.ToClient = func(b []byte) [][]byte {
					var m message.Message
					if m.UnmarshalBinary(b) == nil && m.Type == message.OutputStreamData {
						sent = max(sent, m.SequenceNumber)
						if m.SequenceNumber == lost && tc.drop(sent) {
							return nil
						}
					}
					return [][]byte{b}
				}
				s.Handler = func(ctx context.Context, a *fakessm.Agent) string {
					for range tc.n {
						a.Send(message.Output, []byte("x"))
					}
					return "done"
				}
			}, datachannel.Config{})
			var total int64
			for {
				_, b, err := ch.Receive(t.Context())
				if err == nil {
					total += int64(len(b))
					continue
				}
				if !errors.Is(err, tc.want) {
					t.Errorf("Receive = %v, want %v", err, tc.want)
				}
				break
			}
			if complete := total == tc.n; complete != (tc.want == io.EOF) {
				t.Errorf("received %d of %d messages", total, tc.n)
			}
		})
	}
}

func TestSendContext(t *testing.T) {
	t.Parallel()
	stall, release := make(chan struct{}), make(chan struct{})
	_, ch := openWrapped(t, nil, datachannel.Config{}, func(t datachannel.Transport) datachannel.Transport {
		return &stallingTransport{t, stall, release}
	})
	close(stall)
	send := func(data string) (time.Duration, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := ch.Send(ctx, message.Output, []byte(data))
		return time.Since(start), err
	}
	time.AfterFunc(3*time.Second, func() { close(release) })
	// The first message is queued, so it is not an error that ctx has ended.
	if d, err := send("first"); err != nil || d > time.Second {
		t.Errorf("Send = %v after %v", err, d)
	}
	if d, err := send("second"); !errors.Is(err, context.DeadlineExceeded) || d > time.Second {
		t.Errorf("Send = %v after %v", err, d)
	}
	<-release
	// Only the message that was not sent is missing.
	if err := ch.Send(t.Context(), message.Output, []byte("third")); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for len(got) < len("firstthird") {
		_, b, err := ch.Receive(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, b...)
	}
	if string(got) != "firstthird" {
		t.Errorf("received %q", got)
	}
}

// silentTransport accepts writes but never delivers anything.
type silentTransport struct {
	closed chan struct{}
	once   sync.Once
}

func (t *silentTransport) Read(ctx context.Context) ([]byte, error) {
	select {
	case <-t.closed:
		return nil, io.ErrClosedPipe
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (t *silentTransport) Write(context.Context, []byte) error { return nil }
func (t *silentTransport) Ping(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}
func (t *silentTransport) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

func TestPingDetectsDeadConnection(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err := datachannel.Open(ctx, datachannel.Config{
		PingInterval: 20 * time.Millisecond,
		Connect: func(_ context.Context, resume bool) (datachannel.Transport, error) {
			if resume {
				cancel() // reconnected, as desired
			}
			return &silentTransport{closed: make(chan struct{})}, nil
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Open = %v", err)
	}
}

func TestIgnoresGarbage(t *testing.T) {
	t.Parallel()
	srv, ch := open(t, nil, datachannel.Config{})
	a := srv.Agent()
	a.SendFrame([]byte("garbage"))
	for _, m := range []message.Message{
		{Type: "surprise"},
		{Type: message.StartPublication},
		{Type: message.PausePublication},
		{Type: message.Acknowledge, Payload: []byte("{")},
		{Type: message.Acknowledge, Payload: []byte(`{"AcknowledgedMessageSequenceNumber":999}`)},
		{Type: message.OutputStreamData, SequenceNumber: 1 << 40, Payload: []byte("future")},
		{Type: message.OutputStreamData, SequenceNumber: -1, Payload: []byte("past")},
	} {
		b, err := m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		a.SendFrame(b)
	}
	// The handshake can't be repeated.
	a.Send(message.HandshakeRequest, []byte(`{"AgentVersion":"evil"}`))
	a.Send(message.HandshakeComplete, []byte(`{}`))
	a.Send(message.EncChallengeRequest, []byte(`{}`))
	echo(t, ch, 100)
	if v := ch.Handshake().AgentVersion; v == "evil" {
		t.Error("the handshake was renegotiated")
	}
}

func TestReceiveContextAndClose(t *testing.T) {
	t.Parallel()
	_, ch := open(t, nil, datachannel.Config{})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := ch.Receive(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Receive = %v", err)
	}
	if ch.Err() != nil {
		t.Errorf("Err = %v", ch.Err())
	}
	errc := make(chan error, 1)
	go func() { _, _, err := ch.Receive(context.Background()); errc <- err }()
	ch.Close()
	if err := <-errc; !errors.Is(err, datachannel.ErrClosed) {
		t.Errorf("Receive = %v", err)
	}
	if _, err := ch.Write([]byte("x")); !errors.Is(err, datachannel.ErrClosed) {
		t.Errorf("Write = %v", err)
	}
}

func TestOpenGivesUp(t *testing.T) {
	t.Parallel()
	calls := 0
	connect := func(err error) func(context.Context, bool) (datachannel.Transport, error) {
		calls = 0
		return func(_ context.Context, resume bool) (datachannel.Transport, error) {
			if resume {
				t.Error("resume = true although never connected")
			}
			calls++
			return nil, err
		}
	}
	boom := errors.New("boom")
	_, err := datachannel.Open(t.Context(), datachannel.Config{Connect: connect(datachannel.Permanent(boom))})
	if !errors.Is(err, boom) || calls != 1 {
		t.Errorf("Open = %v after %d calls", err, calls)
	}
	_, err = datachannel.Open(t.Context(), datachannel.Config{Connect: connect(boom), ReconnectTimeout: 300 * time.Millisecond})
	if !errors.Is(err, boom) || calls < 2 {
		t.Errorf("Open = %v after %d calls", err, calls)
	}
	if _, err := datachannel.Open(t.Context(), datachannel.Config{}); err == nil {
		t.Error("Open without Connect succeeded")
	}
}

func TestOpenTimeoutBoundsConnectAndBackoff(t *testing.T) {
	for _, stalled := range []bool{true, false} {
		t.Run(fmt.Sprint(stalled), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			boom := errors.New("connection failed")
			calls := 0
			start := time.Now()
			_, err := datachannel.Open(ctx, datachannel.Config{
				ReconnectTimeout: 40 * time.Millisecond,
				Connect: func(ctx context.Context, _ bool) (datachannel.Transport, error) {
					calls++
					if stalled {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return nil, boom
				},
			})
			if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
				t.Errorf("40ms reconnect timeout took %v", elapsed)
			}
			want := boom
			if stalled {
				want = context.DeadlineExceeded
			}
			if !errors.Is(err, want) || calls != 1 || ctx.Err() != nil {
				t.Errorf("Open = %v after %d calls (caller: %v)", err, calls, ctx.Err())
			}
		})
	}
}

type greetingTransport struct {
	*silentTransport
	greeting []byte
}

func (t *greetingTransport) Read(ctx context.Context) ([]byte, error) {
	if t.greeting != nil {
		b := t.greeting
		t.greeting = nil
		return b, nil
	}
	return t.silentTransport.Read(ctx)
}

func TestReconnectTimeoutBoundsResumedConnect(t *testing.T) {
	frame, err := (&message.Message{Type: message.OutputStreamData, PayloadType: message.Output}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	transport := &greetingTransport{
		silentTransport: &silentTransport{closed: make(chan struct{})},
		greeting:        frame,
	}
	resumed := make(chan struct{})
	ch, err := datachannel.Open(t.Context(), datachannel.Config{
		ReconnectTimeout: 150 * time.Millisecond,
		Connect: func(ctx context.Context, resume bool) (datachannel.Transport, error) {
			if !resume {
				return transport, nil
			}
			close(resumed)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	// A healthy connection outlives the budget; the budget restarts on loss.
	time.Sleep(200 * time.Millisecond)
	if err := ch.Err(); err != nil {
		t.Fatalf("connected channel ended: %v", err)
	}
	_ = transport.Close()
	select {
	case <-ch.Done():
		select {
		case <-resumed:
		default:
			t.Error("no resumed connection was attempted")
		}
		if !errors.Is(ch.Err(), context.DeadlineExceeded) {
			t.Errorf("Err = %v, want context.DeadlineExceeded", ch.Err())
		}
	case <-time.After(750 * time.Millisecond):
		t.Fatal("resumed connection exceeded the reconnect timeout")
	}
}

func TestDialWebsocketRequiresTLS(t *testing.T) {
	for _, url := range []string{"ws://ssmmessages.us-east-1.amazonaws.com/", "http://localhost/", "://"} {
		_, err := datachannel.DialWebsocket(t.Context(), datachannel.WebsocketConfig{URL: url, Token: "secret"})
		if err == nil || !strings.Contains(err.Error(), "stream URL") {
			t.Errorf("DialWebsocket(%q) = %v", url, err)
		}
	}
}

func TestMalformedClosePreservesReason(t *testing.T) {
	frame, err := (&message.Message{
		Type:    message.ChannelClosed,
		Payload: []byte(`{"SchemaVersion":"invalid","Output":"failed to start"}`),
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	srv, ch := open(t, nil, datachannel.Config{})
	srv.Agent().SendFrame(frame)
	if _, _, err := ch.Receive(t.Context()); !errors.Is(err, io.ErrUnexpectedEOF) || ch.CloseReason() != "failed to start" {
		t.Errorf("Receive = %v, reason %q", err, ch.CloseReason())
	}
}

func TestCloseWithSequenceGap(t *testing.T) {
	_, ch := open(t, func(s *fakessm.Server) {
		s.SkipHandshake = true
		s.Handler = func(ctx context.Context, a *fakessm.Agent) string {
			a.Send(message.Output, []byte("start"))
			a.Drain()
			// Sequence 1 never arrives before the agent gives up draining.
			frame, _ := (&message.Message{Type: message.OutputStreamData, SequenceNumber: 2, PayloadType: message.Output, Payload: []byte("end")}).MarshalBinary()
			a.SendFrame(frame)
			return "finished"
		}
	}, datachannel.Config{})
	if _, b, err := ch.Receive(t.Context()); err != nil || string(b) != "start" {
		t.Fatalf("Receive = %q, %v", b, err)
	}
	if _, _, err := ch.Receive(t.Context()); !errors.Is(err, io.ErrUnexpectedEOF) || ch.CloseReason() != "finished" {
		t.Errorf("Receive = %v, reason %q", err, ch.CloseReason())
	}
}

func TestMalformedFrameDoesNotStopVerification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		frame, err := (&message.Message{Type: message.OutputStreamData, PayloadType: message.Output}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		first := &greetingTransport{silentTransport: &silentTransport{closed: make(chan struct{})}, greeting: frame}
		ended := errors.New("ended")
		ch, err := datachannel.Open(t.Context(), datachannel.Config{
			Connect: func(ctx context.Context, resume bool) (datachannel.Transport, error) {
				if !resume {
					return first, nil
				}
				return &greetingTransport{silentTransport: &silentTransport{closed: make(chan struct{})}, greeting: []byte("broken")}, nil
			},
			Verify: func(context.Context) error { return datachannel.Permanent(ended) },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer ch.Close()
		_ = first.Close()
		time.Sleep(3 * time.Second)
		if !errors.Is(ch.Err(), ended) {
			t.Errorf("Err = %v", ch.Err())
		}
	})
}

type scriptedTransport struct {
	frames [][]byte
	idx    int
	closed chan struct{}
	once   sync.Once
}

func (t *scriptedTransport) Read(ctx context.Context) ([]byte, error) {
	if t.idx < len(t.frames) {
		f := t.frames[t.idx]
		t.idx++
		return f, nil
	}
	select {
	case <-t.closed:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (t *scriptedTransport) Write(context.Context, []byte) error { return nil }
func (t *scriptedTransport) Ping(context.Context) error          { return nil }
func (t *scriptedTransport) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

func mustFrame(t *testing.T, seq int64, typ message.PayloadType, payload []byte) []byte {
	t.Helper()
	b, err := (&message.Message{
		Type:           message.OutputStreamData,
		SchemaVersion:  1,
		CreatedDate:    time.Now(),
		SequenceNumber: seq,
		PayloadType:    typ,
		Payload:        payload,
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHandshakePreReadyOutputFloodDoesNotDeadlock(t *testing.T) {
	frames := make([][]byte, 0, 1105)
	var seq int64
	frames = append(frames, mustFrame(t, seq, message.HandshakeRequest, []byte(
		`{"AgentVersion":"3.3.0.0","RequestedClientActions":[{"ActionType":"SessionType","ActionParameters":{"SessionType":"Standard_Stream"}}]}`,
	)))
	seq++
	for range 1100 {
		frames = append(frames, mustFrame(t, seq, message.Output, []byte("pre-ready")))
		seq++
	}
	frames = append(frames, mustFrame(t, seq, message.HandshakeComplete, []byte(`{"CustomerMessage":"ok"}`)))
	seq++
	frames = append(frames, mustFrame(t, seq, message.Output, []byte("real-data")))

	tr := &scriptedTransport{frames: frames, closed: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ch, err := datachannel.Open(ctx, datachannel.Config{
		Connect: func(context.Context, bool) (datachannel.Transport, error) { return tr, nil },
	})
	if err != nil {
		t.Fatalf("Open = %v", err)
	}
	defer ch.Close()
	_, data, err := ch.Receive(ctx)
	if err != nil || string(data) != "real-data" {
		t.Fatalf("Receive = %q, %v, want real-data", data, err)
	}
}

func TestHandshakeCompleteRequiresEncryptionChallenge(t *testing.T) {
	frames := [][]byte{
		mustFrame(t, 0, message.HandshakeRequest, []byte(
			`{"AgentVersion":"3.3.0.0","RequestedClientActions":[{"ActionType":"SessionType","ActionParameters":{"SessionType":"Standard_Stream"}},{"ActionType":"KMSEncryption","ActionParameters":{"KMSKeyId":"key-1"}}]}`,
		)),
		mustFrame(t, 1, message.HandshakeComplete, []byte(`{}`)),
	}
	tr := &scriptedTransport{frames: frames, closed: make(chan struct{})}
	_, err := datachannel.Open(t.Context(), datachannel.Config{
		Connect: func(context.Context, bool) (datachannel.Transport, error) { return tr, nil },
		DataKey: func(context.Context, string, string) ([]byte, []byte, error) {
			return make([]byte, 64), []byte("ct"), nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "without encryption challenge") {
		t.Fatalf("Open = %v, want missing encryption challenge error", err)
	}
}
