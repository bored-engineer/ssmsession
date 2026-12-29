package message_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/ssmsession/internal/message"
	"github.com/google/uuid"
)

// golden was produced by SerializeClientMessage of aws/session-manager-plugin
// 1.3.0.0.
const golden = "00000074696e7075745f73747265616d5f64617461202020202020202020202020202020000000010000018bcfe5687b000000000000002a00000000000000038899aabbccddeeff00112233445566772cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824000000010000000568656c6c6f"

func goldenMessage() message.Message {
	return message.Message{
		Type:           message.InputStreamData,
		SchemaVersion:  1,
		CreatedDate:    time.UnixMilli(1700000000123),
		SequenceNumber: 42,
		Flags:          message.FlagSYN | message.FlagFIN,
		ID:             uuid.MustParse("00112233-4455-6677-8899-aabbccddeeff"),
		PayloadType:    message.Output,
		Payload:        []byte("hello"),
	}
}

func TestGolden(t *testing.T) {
	want := goldenMessage()
	b, err := want.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(b); got != golden {
		t.Errorf("MarshalBinary =\n%s, want\n%s", got, golden)
	}
	var got message.Message
	if err := got.UnmarshalBinary(b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("UnmarshalBinary = %+v, want %+v", got, want)
	}
}

func TestMarshalInvalidType(t *testing.T) {
	for _, typ := range []message.Type{"", message.Type(strings.Repeat("x", 33))} {
		if _, err := (&message.Message{Type: typ}).MarshalBinary(); err == nil {
			t.Errorf("MarshalBinary accepted type %q", typ)
		}
	}
}

func TestUnmarshalErrors(t *testing.T) {
	valid, _ := hex.DecodeString(golden)
	for name, tc := range map[string]struct {
		mutate func(b []byte) []byte
		want   error
	}{
		"empty":             {func([]byte) []byte { return nil }, message.ErrTruncated},
		"short header":      {func(b []byte) []byte { return b[:message.HeaderSize-1] }, message.ErrTruncated},
		"short payload":     {func(b []byte) []byte { return b[:len(b)-1] }, message.ErrTruncated},
		"corrupt payload":   {func(b []byte) []byte { b[len(b)-1]++; return b }, message.ErrDigest},
		"small header size": {func(b []byte) []byte { b[3] = 1; return b }, message.ErrHeader},
		"huge header size":  {func(b []byte) []byte { b[0] = 0xff; return b }, message.ErrHeader},
	} {
		t.Run(name, func(t *testing.T) {
			var m message.Message
			if err := m.UnmarshalBinary(tc.mutate(bytes.Clone(valid))); !errors.Is(err, tc.want) {
				t.Errorf("UnmarshalBinary = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFlagValue(t *testing.T) {
	b, err := message.TerminateSession.MarshalBinary()
	if err != nil || !bytes.Equal(b, []byte{0, 0, 0, 2}) {
		t.Errorf("MarshalBinary = %v, %v", b, err)
	}
	var f message.FlagValue
	if err := f.UnmarshalBinary(b); err != nil || f != message.TerminateSession {
		t.Errorf("UnmarshalBinary = %v, %v", f, err)
	}
	if err := f.UnmarshalBinary(b[:3]); err == nil {
		t.Error("UnmarshalBinary accepted 3 bytes")
	}
}

func TestJSONKeys(t *testing.T) {
	for want, v := range map[string]any{
		`{"MessageSchemaVersion":"1.0","RequestId":"r","TokenValue":"t","ClientId":"c","ClientVersion":"v"}`:                                            message.OpenDataChannelInput{"1.0", "r", "t", "c", "v"},
		`{"AcknowledgedMessageType":"output_stream_data","AcknowledgedMessageId":"i","AcknowledgedMessageSequenceNumber":7,"IsSequentialMessage":true}`: message.AcknowledgeContent{message.OutputStreamData, "i", 7, true},
		`{"cols":80,"rows":24}`: message.SizeData{80, 24},
	} {
		if got, err := json.Marshal(v); err != nil || string(got) != want {
			t.Errorf("Marshal(%T) = %s, %v", v, got, err)
		}
	}
}

func FuzzUnmarshal(f *testing.F) {
	b, _ := hex.DecodeString(golden)
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		var m message.Message
		if m.UnmarshalBinary(b) != nil || m.Type == "" {
			return
		}
		b2, err := m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		var m2 message.Message
		if err := m2.UnmarshalBinary(b2); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(m, m2) {
			t.Fatalf("%+v != %+v", m, m2)
		}
	})
}

func TestExtendedHeader(t *testing.T) {
	want := goldenMessage()
	b, err := want.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	offset := message.HeaderSize - 4
	b = bytes.Join([][]byte{b[:offset], {1, 2, 3, 4}, b[offset:]}, nil)
	b[3] += 4
	var got message.Message
	if err := got.UnmarshalBinary(b); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("extended header = %+v, %v", got, err)
	}
}
