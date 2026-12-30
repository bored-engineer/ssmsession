package datachannel_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bored-engineer/ssmsession/internal/datachannel"
	"github.com/bored-engineer/ssmsession/internal/message"
)

func marshal(t *testing.T, m message.Message) []byte {
	t.Helper()
	b, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestReconnectNeedsProgress resumes on connections that deliver a frame and
// are lost right after it.
func TestReconnectNeedsProgress(t *testing.T) {
	output := func(seq int64) message.Message {
		return message.Message{Type: message.OutputStreamData, PayloadType: message.Output, SequenceNumber: seq}
	}
	for name, tc := range map[string]struct {
		frame func(attempt int64) message.Message
		alive bool
	}{
		"publication": {frame: func(int64) message.Message { return message.Message{Type: message.StartPublication} }},
		"duplicate":   {frame: func(int64) message.Message { return output(0) }},
		"output":      {frame: output, alive: true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var attempt int64
				ch, err := datachannel.Open(t.Context(), datachannel.Config{
					ReconnectTimeout: time.Second,
					PingInterval:     -1,
					Connect: func(_ context.Context, resume bool) (datachannel.Transport, error) {
						m := output(0)
						if resume {
							attempt++
							m = tc.frame(attempt)
						}
						tr := &greetingTransport{&silentTransport{closed: make(chan struct{})}, marshal(t, m)}
						_ = tr.Close()
						return tr, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer ch.Close()
				time.Sleep(5 * time.Second)
				synctest.Wait()
				if alive := ch.Err() == nil; alive != tc.alive {
					t.Errorf("Err = %v after %d attempts", ch.Err(), attempt)
				}
			})
		})
	}
}

// TestPacingDoesNotDelayResendTimeout expires messages while others wait for
// their turn to be sent.
func TestPacingDoesNotDelayResendTimeout(t *testing.T) {
	for name, reconnect := range map[string]bool{"retry": false, "replay": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				greeting := marshal(t, message.Message{Type: message.OutputStreamData, PayloadType: message.Output})
				var transports []*greetingTransport
				ch, err := datachannel.Open(t.Context(), datachannel.Config{
					SendInterval:  10 * time.Second,
					ResendTimeout: 15 * time.Second,
					PingInterval:  -1,
					Connect: func(_ context.Context, resume bool) (datachannel.Transport, error) {
						tr := &greetingTransport{&silentTransport{closed: make(chan struct{})}, nil}
						if !resume {
							tr.greeting = greeting
						}
						transports = append(transports, tr)
						return tr, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer ch.Close()
				start := time.Now()
				for range 2 {
					if _, err := ch.Write([]byte("x")); err != nil {
						t.Fatal(err)
					}
				}
				want := 15 * time.Second
				if reconnect {
					// The first message is replayed 10s after the second was sent.
					// Until then neither may expire, as they were not sent again.
					_ = transports[0].Close()
					want = 35 * time.Second
				}
				<-ch.Done()
				if got := time.Since(start); !errors.Is(ch.Err(), datachannel.ErrUnacknowledged) || got < want || got > want+time.Second {
					t.Errorf("Err = %v after %v, want ErrUnacknowledged after %v", ch.Err(), got, want)
				}
			})
		})
	}
}

func TestCloseInput(t *testing.T) {
	_, ch := open(t, nil, datachannel.Config{})
	if _, err := ch.Write([]byte("accepted")); err != nil {
		t.Fatal(err)
	}
	ch.CloseInput()
	if n, err := ch.Write([]byte("late")); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Errorf("Write = %d, %v", n, err)
	}
	if err := ch.Send(t.Context(), message.Size, []byte("{}")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Send = %v", err)
	}
	if err := ch.SendFlag(t.Context(), message.TerminateSession); err != nil {
		t.Errorf("SendFlag = %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		for {
			if _, _, err := ch.Receive(ctx); err != nil {
				return
			}
		}
	}()
	if err := ch.Flush(ctx); err != nil {
		t.Errorf("Flush = %v", err)
	}
}

// TestReconnectIdleShortTimeout reconnects an idle channel whose reconnect
// timeout is shorter than healthyAfter.
func TestReconnectIdleShortTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		greeting := marshal(t, message.Message{Type: message.OutputStreamData, PayloadType: message.Output})
		var transports []*greetingTransport
		ch, err := datachannel.Open(t.Context(), datachannel.Config{
			ReconnectTimeout: 500 * time.Millisecond,
			PingInterval:     -1,
			Connect: func(_ context.Context, resume bool) (datachannel.Transport, error) {
				tr := &greetingTransport{&silentTransport{closed: make(chan struct{})}, nil}
				if !resume {
					tr.greeting = greeting
				}
				transports = append(transports, tr)
				return tr, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer ch.Close()
		// First drop resets downSince via greeting activity.
		_ = transports[0].Close()
		time.Sleep(time.Second) // second connection stays up idle longer than ReconnectTimeout
		synctest.Wait()
		if len(transports) != 2 {
			t.Fatalf("got %d connections, want 2", len(transports))
		}
		_ = transports[1].Close()
		time.Sleep(300 * time.Millisecond)
		synctest.Wait()
		if ch.Err() != nil || len(transports) != 3 {
			t.Errorf("Err = %v after %d connections, want 3 connections", ch.Err(), len(transports))
		}
	})
}

func TestNegativeTimeoutsUseDefaults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		greeting := marshal(t, message.Message{Type: message.OutputStreamData, PayloadType: message.Output})
		ch, err := datachannel.Open(t.Context(), datachannel.Config{
			ReconnectTimeout: -1,
			ResendTimeout:    -1,
			PingInterval:     -1,
			Connect: func(context.Context, bool) (datachannel.Transport, error) {
				return &greetingTransport{&silentTransport{closed: make(chan struct{})}, greeting}, nil
			},
		})
		if err != nil {
			t.Fatalf("Open = %v", err)
		}
		defer ch.Close()
		if _, err := ch.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if ch.Err() != nil {
			t.Errorf("Err = %v, want channel alive", ch.Err())
		}
	})
}
