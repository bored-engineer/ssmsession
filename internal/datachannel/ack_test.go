package datachannel

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/bored-engineer/ssmsession/internal/message"
	"github.com/google/uuid"
)

func TestAckMustMatchPendingInput(t *testing.T) {
	id := uuid.New()
	c := &Channel{
		unacked:   []*pending{{seq: 0, id: id, typ: message.Output, last: time.Now()}},
		acked:     make(chan struct{}),
		outputEnd: 1,
		rto:       newRTOEstimator(),
	}
	deliver := func(payload string) {
		t.Helper()
		if err := c.handle(&message.Message{Type: message.Acknowledge, Payload: []byte(payload)}); err != nil {
			t.Fatal(err)
		}
	}
	ack := map[string]any{
		"AcknowledgedMessageType":           message.InputStreamData,
		"AcknowledgedMessageId":             id.String(),
		"AcknowledgedMessageSequenceNumber": 0,
		"IsSequentialMessage":               true,
	}
	encode := func() string {
		t.Helper()
		b, err := json.Marshal(ack)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	invalid := []string{"{}", "null"}
	for key, wrong := range map[string]any{
		"AcknowledgedMessageType":           message.OutputStreamData,
		"AcknowledgedMessageId":             uuid.NewString(),
		"AcknowledgedMessageSequenceNumber": 1,
		"IsSequentialMessage":               false,
	} {
		valid := ack[key]
		delete(ack, key)
		invalid = append(invalid, encode())
		ack[key] = nil
		invalid = append(invalid, encode())
		ack[key] = wrong
		invalid = append(invalid, encode())
		ack[key] = valid
	}
	for _, payload := range invalid {
		deliver(payload)
		if !c.PendingOutput() || c.activity.Load() != 0 {
			t.Fatalf("invalid acknowledgement advanced delivery: %s", payload)
		}
	}
	deliver(encode())
	if c.PendingOutput() || c.activity.Load() != 1 {
		t.Fatal("valid acknowledgement for sequence zero did not advance delivery")
	}
}
