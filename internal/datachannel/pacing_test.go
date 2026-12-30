package datachannel_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bored-engineer/ssmsession/internal/datachannel"
	"github.com/bored-engineer/ssmsession/internal/message"
)

type transmission struct {
	seq int64
	at  time.Time
}

type recordingTransport struct {
	*greetingTransport
	writes chan transmission
}

func (r *recordingTransport) Write(_ context.Context, frame []byte) error {
	var m message.Message
	if err := m.UnmarshalBinary(frame); err != nil {
		return err
	}
	if m.Type == message.InputStreamData {
		r.writes <- transmission{m.SequenceNumber, time.Now()}
	}
	return nil
}

func TestPaceReplayAndRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Longer than reconnect backoff, shorter than the initial retry timeout.
		const interval = 150 * time.Millisecond
		writes := make(chan transmission, 16)
		transport := func(greeting []byte) *recordingTransport {
			return &recordingTransport{&greetingTransport{
				silentTransport: &silentTransport{closed: make(chan struct{})},
				greeting:        greeting,
			}, writes}
		}
		frame, err := (&message.Message{Type: message.OutputStreamData, PayloadType: message.Output}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		first := transport(frame)
		ch, err := datachannel.Open(t.Context(), datachannel.Config{
			SendInterval: interval,
			Connect: func(_ context.Context, resume bool) (datachannel.Transport, error) {
				if !resume {
					return first, nil
				}
				return transport(nil), nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer ch.Close()
		var last time.Time
		check := func(seq int64) {
			t.Helper()
			select {
			case w := <-writes:
				if w.seq != seq || w.at.Sub(last) < interval {
					t.Fatalf("sent sequence %d after %v, want %d after at least %v", w.seq, w.at.Sub(last), seq, interval)
				}
				last = w.at
			case <-time.After(time.Second):
				t.Fatalf("waiting for sequence %d", seq)
			}
		}
		send := func() {
			t.Helper()
			if _, err := ch.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
		send()
		check(0)
		send()
		check(1)
		_ = first.Close()
		check(0) // replay starts
		send()   // must wait for replay
		check(1)
		check(2)
		check(0) // oldest unacknowledged message is retried
	})
}
