// Package message implements the binary framing and JSON payloads exchanged
// with the AWS Systems Manager message gateway (ssmmessages) over a session's
// data channel. It performs no I/O.
package message

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Type identifies the kind of a Message.
type Type string

// Message types used on a data channel.
const (
	// InputStreamData carries a payload from the client to the agent.
	InputStreamData Type = "input_stream_data"
	// OutputStreamData carries a payload from the agent to the client.
	OutputStreamData Type = "output_stream_data"
	// Acknowledge confirms receipt of a stream data message.
	Acknowledge Type = "acknowledge"
	// ChannelClosed reports that the session has ended.
	ChannelClosed Type = "channel_closed"
	// StartPublication reports that the agent's channel is active.
	StartPublication Type = "start_publication"
	// PausePublication reports that the agent's channel is inactive.
	PausePublication Type = "pause_publication"
)

// PayloadType identifies the contents of a stream data message.
type PayloadType uint32

// Payload types carried by stream data messages.
const (
	Output               PayloadType = 1
	Error                PayloadType = 2
	Size                 PayloadType = 3
	Parameter            PayloadType = 4
	HandshakeRequest     PayloadType = 5
	HandshakeResponse    PayloadType = 6
	HandshakeComplete    PayloadType = 7
	EncChallengeRequest  PayloadType = 8
	EncChallengeResponse PayloadType = 9
	Flag                 PayloadType = 10
	StdErr               PayloadType = 11
	ExitCode             PayloadType = 12
)

// Message flags.
const (
	// FlagSYN marks the first message of a stream.
	FlagSYN uint64 = 1 << 0
	// FlagFIN marks the last message of a stream.
	FlagFIN uint64 = 1 << 1
)

// Field offsets. All integers are big endian.
//
//	| HL (4) | MessageType (32) | SchemaVersion (4) | CreatedDate (8) |
//	| SequenceNumber (8) | Flags (8) | MessageId (16) | PayloadDigest (32) |
//	| PayloadType (4) | PayloadLength (4) | Payload ... |
//
// HL is the offset of PayloadLength, not of Payload.
const (
	offType          = 4
	offSchema        = offType + 32
	offCreated       = offSchema + 4
	offSequence      = offCreated + 8
	offFlags         = offSequence + 8
	offID            = offFlags + 8
	offDigest        = offID + 16
	offPayloadType   = offDigest + sha256.Size
	offPayloadLength = offPayloadType + 4

	// HeaderSize is the number of bytes preceding the payload.
	HeaderSize = offPayloadLength + 4
)

// Errors returned by [Message.UnmarshalBinary].
var (
	ErrTruncated = errors.New("message: truncated")
	ErrHeader    = errors.New("message: invalid header length")
	ErrDigest    = errors.New("message: payload digest mismatch")
)

// Message is a single frame on a data channel.
type Message struct {
	Type           Type
	SchemaVersion  uint32
	CreatedDate    time.Time // millisecond precision
	SequenceNumber int64
	Flags          uint64
	ID             uuid.UUID
	PayloadType    PayloadType
	Payload        []byte
}

// MarshalBinary implements [encoding.BinaryMarshaler].
func (m *Message) MarshalBinary() ([]byte, error) {
	if len(m.Type) == 0 || len(m.Type) > offSchema-offType {
		return nil, fmt.Errorf("message: invalid type %q", m.Type)
	}
	if uint64(len(m.Payload)) > 1<<32-1 {
		return nil, fmt.Errorf("message: payload of %d bytes is too large", len(m.Payload))
	}
	b := make([]byte, HeaderSize+len(m.Payload))
	binary.BigEndian.PutUint32(b, offPayloadLength)
	// The type is padded with spaces.
	n := copy(b[offType:offSchema], m.Type)
	for i := offType + n; i < offSchema; i++ {
		b[i] = ' '
	}
	binary.BigEndian.PutUint32(b[offSchema:], m.SchemaVersion)
	binary.BigEndian.PutUint64(b[offCreated:], uint64(m.CreatedDate.UnixMilli()))
	binary.BigEndian.PutUint64(b[offSequence:], uint64(m.SequenceNumber))
	binary.BigEndian.PutUint64(b[offFlags:], m.Flags)
	// The UUID is sent as two longs, least significant first.
	copy(b[offID:], m.ID[8:])
	copy(b[offID+8:], m.ID[:8])
	digest := sha256.Sum256(m.Payload)
	copy(b[offDigest:], digest[:])
	binary.BigEndian.PutUint32(b[offPayloadType:], uint32(m.PayloadType))
	binary.BigEndian.PutUint32(b[offPayloadLength:], uint32(len(m.Payload)))
	copy(b[HeaderSize:], m.Payload)
	return b, nil
}

// UnmarshalBinary implements [encoding.BinaryUnmarshaler]. It verifies the
// payload digest. The payload is copied from b.
func (m *Message) UnmarshalBinary(b []byte) error {
	if len(b) < HeaderSize {
		return ErrTruncated
	}
	// Honour the advertised header length so that fields appended to the
	// header by a future schema are skipped.
	hl := uint64(binary.BigEndian.Uint32(b))
	if hl < offPayloadLength || hl+4 > uint64(len(b)) {
		return ErrHeader
	}
	length := uint64(binary.BigEndian.Uint32(b[offPayloadLength:]))
	payload := b[hl+4:]
	if uint64(len(payload)) < length {
		return ErrTruncated
	}
	payload = payload[:length]
	if length > 0 {
		if digest := sha256.Sum256(payload); !bytes.Equal(digest[:], b[offDigest:offPayloadType]) {
			return ErrDigest
		}
	}
	m.Type = Type(bytes.Trim(b[offType:offSchema], "\x00 "))
	m.SchemaVersion = binary.BigEndian.Uint32(b[offSchema:])
	m.CreatedDate = time.UnixMilli(int64(binary.BigEndian.Uint64(b[offCreated:])))
	m.SequenceNumber = int64(binary.BigEndian.Uint64(b[offSequence:]))
	m.Flags = binary.BigEndian.Uint64(b[offFlags:])
	copy(m.ID[8:], b[offID:])
	copy(m.ID[:8], b[offID+8:offDigest])
	m.PayloadType = PayloadType(binary.BigEndian.Uint32(b[offPayloadType:]))
	m.Payload = bytes.Clone(payload)
	return nil
}
