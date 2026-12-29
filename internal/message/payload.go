package message

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"
)

// OpenDataChannelInput is the first (text) frame sent on a new websocket. It
// authenticates the connection.
type OpenDataChannelInput struct {
	MessageSchemaVersion string
	RequestID            string `json:"RequestId"`
	TokenValue           string
	ClientID             string `json:"ClientId"`
	ClientVersion        string
}

// AcknowledgeContent is the payload of an [Acknowledge] message.
type AcknowledgeContent struct {
	MessageType         Type   `json:"AcknowledgedMessageType"`
	MessageID           string `json:"AcknowledgedMessageId"`
	SequenceNumber      int64  `json:"AcknowledgedMessageSequenceNumber"`
	IsSequentialMessage bool
}

// ChannelClosedContent is the payload of a [ChannelClosed] message.
type ChannelClosedContent struct {
	MessageID     string `json:"MessageId"`
	CreatedDate   string
	DestinationID string `json:"DestinationId"`
	SessionID     string `json:"SessionId"`
	MessageType   Type
	SchemaVersion int
	// Output describes why the session ended. It is usually empty.
	Output string
}

// SizeData is the payload of a [Size] message.
type SizeData struct {
	Cols uint32 `json:"cols"`
	Rows uint32 `json:"rows"`
}

// FlagValue is the payload of a [Flag] message.
type FlagValue uint32

// Flag values exchanged by port sessions.
const (
	// DisconnectToPort tells the agent that the local connection was closed.
	DisconnectToPort FlagValue = 1
	// TerminateSession tells the agent to end the session.
	TerminateSession FlagValue = 2
	// ConnectToPortError tells the client that the agent could not connect
	// to the destination.
	ConnectToPortError FlagValue = 3
)

// MarshalBinary implements [encoding.BinaryMarshaler].
func (f FlagValue) MarshalBinary() ([]byte, error) {
	return binary.BigEndian.AppendUint32(nil, uint32(f)), nil
}

// UnmarshalBinary implements [encoding.BinaryUnmarshaler].
func (f *FlagValue) UnmarshalBinary(b []byte) error {
	if len(b) != 4 {
		return fmt.Errorf("message: flag payload has %d bytes, want 4", len(b))
	}
	*f = FlagValue(binary.BigEndian.Uint32(b))
	return nil
}

// ActionType is an action requested of the client during the handshake.
type ActionType string

// Handshake actions.
const (
	ActionKMSEncryption ActionType = "KMSEncryption"
	ActionSessionType   ActionType = "SessionType"
)

// ActionStatus is the result of a handshake action.
type ActionStatus int

// Handshake action results.
const (
	ActionSuccess     ActionStatus = 1
	ActionFailed      ActionStatus = 2
	ActionUnsupported ActionStatus = 3
)

// SessionType is the name of the agent plugin serving a session.
type SessionType string

// Session types.
const (
	StandardStream         SessionType = "Standard_Stream"
	InteractiveCommands    SessionType = "InteractiveCommands"
	NonInteractiveCommands SessionType = "NonInteractiveCommands"
	Port                   SessionType = "Port"
)

// HandshakeRequestPayload is the payload of a [HandshakeRequest] message.
type HandshakeRequestPayload struct {
	AgentVersion           string
	RequestedClientActions []RequestedClientAction
}

// RequestedClientAction is an action requested by the agent.
type RequestedClientAction struct {
	ActionType       ActionType
	ActionParameters json.RawMessage
}

// SessionTypeRequest is the parameters of [ActionSessionType].
type SessionTypeRequest struct {
	SessionType SessionType
	Properties  json.RawMessage
}

// KMSEncryptionRequest is the parameters of [ActionKMSEncryption].
type KMSEncryptionRequest struct {
	KMSKeyID  string `json:"KMSKeyId"`
	Challenge string `json:",omitempty"`
}

// KMSEncryptionResponse is the result of [ActionKMSEncryption].
type KMSEncryptionResponse struct {
	KMSCipherTextKey         []byte
	KMSCipherTextHash        []byte
	ChallengeAcknowledgement bool `json:",omitempty"`
}

// HandshakeResponsePayload is the payload of a [HandshakeResponse] message.
type HandshakeResponsePayload struct {
	ClientVersion          string
	ProcessedClientActions []ProcessedClientAction
	Errors                 []string
}

// ProcessedClientAction is the result of an action.
type ProcessedClientAction struct {
	ActionType   ActionType
	ActionStatus ActionStatus
	ActionResult any
	Error        string
}

// HandshakeCompletePayload is the payload of a [HandshakeComplete] message.
type HandshakeCompletePayload struct {
	HandshakeTimeToComplete time.Duration
	CustomerMessage         string
}

// EncryptionChallenge is the payload of [EncChallengeRequest] and
// [EncChallengeResponse] messages.
type EncryptionChallenge struct {
	Challenge []byte
}
