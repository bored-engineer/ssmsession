package datachannel

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestVerifyRetriesTransientErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ended := errors.New("session ended")
		calls := 0
		c := &Channel{ctx: ctx, cancel: cancel, done: make(chan struct{}), cfg: Config{
			Verify: func(context.Context) error {
				calls++
				if calls <= len(verifyAfter) {
					return errors.New("temporarily unavailable")
				}
				return Permanent(ended)
			},
		}}
		go c.verifyLoop(ctx, 0)
		time.Sleep(73 * time.Second)
		synctest.Wait()
		if calls != 4 || !errors.Is(c.Err(), ended) {
			t.Errorf("verification stopped after %d calls: %v", calls, c.Err())
		}
	})
}

func TestVerifyStopsAfterSuccessfulChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		calls := 0
		c := &Channel{ctx: ctx, cancel: cancel, done: make(chan struct{}), cfg: Config{
			Verify: func(context.Context) error { calls++; return nil },
		}}
		go c.verifyLoop(ctx, 0)
		time.Sleep(73 * time.Second)
		synctest.Wait()
		if calls != len(verifyAfter) || c.Err() != nil {
			t.Errorf("verification made %d calls: %v", calls, c.Err())
		}
	})
}

// TestVerifyKeepsArrivingOutput receives output while the API reports that the
// session has ended.
func TestVerifyKeepsArrivingOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ended := errors.New("session ended")
		c := &Channel{ctx: ctx, cancel: cancel, done: make(chan struct{})}
		c.cfg.Verify = func(context.Context) error {
			c.activity.Add(1)
			c.blocked.Store(true) // the consumer is slow
			return Permanent(ended)
		}
		go c.verifyLoop(ctx, 0)
		time.Sleep(time.Minute)
		synctest.Wait()
		if c.Err() != nil {
			t.Fatalf("the channel ended before its output was received: %v", c.Err())
		}
		c.activity.Add(1)
		c.blocked.Store(false)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if !errors.Is(c.Err(), ended) {
			t.Errorf("Err = %v, want %v", c.Err(), ended)
		}
	})
}
