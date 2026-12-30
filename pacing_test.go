package ssmsession

import (
	"context"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
)

func TestSendIntervalDefault(t *testing.T) {
	if got := New(aws.Config{}).opts.SendInterval; got != time.Millisecond {
		t.Errorf("SendInterval = %v by default", got)
	}
	unrelated := New(aws.Config{}, func(o *Options) { o.ReconnectTimeout = time.Second })
	if got := unrelated.opts.SendInterval; got != time.Millisecond {
		t.Errorf("SendInterval = %v with other options", got)
	}
}

func TestSendInterval(t *testing.T) {
	const messages = 50
	// upload returns how long it takes to send the messages.
	upload := func(t *testing.T, interval time.Duration) time.Duration {
		srv := fakessm.New()
		defer srv.Close()
		srv.Handler = func(ctx context.Context, _ *fakessm.Agent) string { <-ctx.Done(); return "" }
		client := New(aws.Config{}, func(o *Options) {
			o.SSM, o.KMS = srv, srv
			o.SendInterval = interval
		})
		sh, err := client.Shell(t.Context(), &ShellInput{Target: "i-1"})
		if err != nil {
			t.Fatal(err)
		}
		defer sh.Close()
		start := time.Now()
		if _, err := sh.Write(make([]byte, messages<<10)); err != nil {
			t.Fatal(err)
		}
		return time.Since(start)
	}
	const interval = 20 * time.Millisecond
	const want = (messages - 1) * interval
	if d := upload(t, interval); d < want {
		t.Errorf("sent %d messages in %v, want at least %v", messages, d, want)
	}
	// Even the default can't be faster than this. Slow machines may need several
	// attempts to be.
	const limit = (messages - 1) * defaultSendInterval
	fastest := upload(t, 0)
	for i := 0; i < 10 && fastest >= limit; i++ {
		fastest = min(fastest, upload(t, 0))
	}
	if fastest >= limit {
		t.Errorf("sent %d messages in %v without a limit", messages, fastest)
	}
}
