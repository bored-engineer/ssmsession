// Package fakessm is an in-process imitation of the SSM and KMS APIs, the
// message gateway and the SSM agent. Its protocol logic follows the source of
// amazon-ssm-agent and is deliberately independent of package datachannel.
package fakessm

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"
	"github.com/bored-engineer/ssmsession/internal/message"
	"github.com/coder/websocket"
	"github.com/google/uuid"
)

// Server implements the SSM and KMS APIs. Its fields must be set before the
// first session is started.
type Server struct {
	// Handler plays the part of the session plugin. The session is closed with
	// the returned reason.
	Handler func(ctx context.Context, a *Agent) (reason string)
	// Handshake configuration.
	AgentVersion  string
	SessionType   message.SessionType
	Properties    any
	SkipHandshake bool
	KMSKeyID      string
	KMSChallenge  string // if set, require challenge acknowledgement
	ExtraAction   message.ActionType
	// Mangle, if set, replaces a frame with zero or more others.
	ToClient, ToAgent func(frame []byte) [][]byte
	// ResumeErr fails ResumeSession, ResumeExpired returns no token.
	ResumeErr     error
	ResumeExpired bool
	TerminateErr  error
	// DenyDocument is the name of a document StartSession denies access to.
	DenyDocument string
	// OnResume, if set, is called after a token was issued by ResumeSession.
	OnResume func()

	http *httptest.Server

	mu         sync.Mutex
	agents     map[string]*Agent // by session ID
	tokens     map[string]*Agent
	Started    []*ssm.StartSessionInput
	Terminated []string
	Resumed    int
	Headers    []http.Header
	Contexts   []map[string]string // KMS encryption contexts
}

// New returns a running server.
func New() *Server {
	s := &Server{
		AgentVersion: "3.3.1611.0",
		SessionType:  message.StandardStream,
		agents:       map[string]*Agent{},
		tokens:       map[string]*Agent{},
	}
	s.http = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// Close ends all sessions.
func (s *Server) Close() {
	s.mu.Lock()
	var agents []*Agent
	for _, a := range s.agents {
		agents = append(agents, a)
	}
	s.mu.Unlock()
	for _, a := range agents {
		a.cancel()
		a.Disconnect()
		a.started.Do(func() {}) // a late connection must not start it anymore
		a.wg.Wait()
	}
	s.http.Close()
}

// Lock returns with the exported records locked.
func (s *Server) Lock() func() {
	s.mu.Lock()
	return s.mu.Unlock
}

// Agent returns the agent of the only session.
func (s *Server) Agent() *Agent {
	defer s.Lock()()
	for _, a := range s.agents {
		return a
	}
	return nil
}

func (s *Server) issue(a *Agent) (url, token *string) {
	t := uuid.NewString()
	s.tokens[t] = a
	u := "ws" + strings.TrimPrefix(s.http.URL, "http") + "/v1/data-channel/" + a.ID + "?role=publish_subscribe"
	return &u, &t
}

// StartSession implements the SSM API.
func (s *Server) StartSession(_ context.Context, in *ssm.StartSessionInput, _ ...func(*ssm.Options)) (*ssm.StartSessionOutput, error) {
	defer s.Lock()()
	if in.Target == nil {
		return nil, errors.New("missing target")
	}
	document := aws.ToString(in.DocumentName)
	if document != "" && document == s.DenyDocument {
		return nil, &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "not authorized to perform: ssm:StartSession"}
	}
	s.Started = append(s.Started, in)
	a := &Agent{
		SSH:     document == "AWS-StartSSHSession",
		ID:      "user-" + uuid.NewString(),
		s:       s,
		In:      make(chan Payload, 10000),
		control: make(chan Payload, 10),
		early:   map[int64]*message.Message{},
	}
	a.ctx, a.cancel = context.WithCancel(context.Background())
	s.agents[a.ID] = a
	url, token := s.issue(a)
	return &ssm.StartSessionOutput{SessionId: &a.ID, StreamUrl: url, TokenValue: token}, nil
}

// ResumeSession implements the SSM API.
func (s *Server) ResumeSession(_ context.Context, in *ssm.ResumeSessionInput, _ ...func(*ssm.Options)) (*ssm.ResumeSessionOutput, error) {
	if s.OnResume != nil {
		defer s.OnResume()
	}
	defer s.Lock()()
	s.Resumed++
	a := s.agents[*in.SessionId]
	switch {
	case a != nil && a.Ended():
		return nil, &smithy.GenericAPIError{Code: "ValidationException", Message: "Session is not in a valid state"}
	case s.ResumeErr != nil:
		return nil, s.ResumeErr
	case a == nil:
		return nil, &types.DoesNotExistException{}
	case s.ResumeExpired:
		return &ssm.ResumeSessionOutput{SessionId: in.SessionId}, nil
	}
	url, token := s.issue(a)
	return &ssm.ResumeSessionOutput{SessionId: in.SessionId, StreamUrl: url, TokenValue: token}, nil
}

// TerminateSession implements the SSM API.
func (s *Server) TerminateSession(_ context.Context, in *ssm.TerminateSessionInput, _ ...func(*ssm.Options)) (*ssm.TerminateSessionOutput, error) {
	defer s.Lock()()
	s.Terminated = append(s.Terminated, *in.SessionId)
	if s.TerminateErr != nil {
		return nil, s.TerminateErr
	}
	if a := s.agents[*in.SessionId]; a != nil {
		a.cancel()
	}
	return &ssm.TerminateSessionOutput{SessionId: in.SessionId}, nil
}

// GenerateDataKey implements the KMS API. The "ciphertext" is the reversed key.
func (s *Server) GenerateDataKey(_ context.Context, in *kms.GenerateDataKeyInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	defer s.Lock()()
	if *in.KeyId != s.KMSKeyID {
		return nil, fmt.Errorf("access denied to key %q", *in.KeyId)
	}
	s.Contexts = append(s.Contexts, in.EncryptionContext)
	key := make([]byte, *in.NumberOfBytes)
	_, _ = rand.Read(key)
	return &kms.GenerateDataKeyOutput{KeyId: in.KeyId, Plaintext: key, CiphertextBlob: reversed(key)}, nil
}

func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	typ, b, err := conn.Read(r.Context())
	if err != nil {
		return
	}
	// Decoded loosely, to verify the literal JSON keys.
	var open map[string]string
	if err := json.Unmarshal(b, &open); err != nil || typ != websocket.MessageText ||
		open["MessageSchemaVersion"] != "1.0" || len(open["RequestId"]) < 16 || open["ClientId"] == "" || open["ClientVersion"] == "" {
		_ = conn.Close(websocket.StatusPolicyViolation, "bad open data channel input")
		return
	}
	s.mu.Lock()
	a := s.tokens[open["TokenValue"]]
	delete(s.tokens, open["TokenValue"]) // tokens are single use
	s.Headers = append(s.Headers, r.Header)
	s.mu.Unlock()
	if a == nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "bad token")
		return
	}
	a.serve(conn)
}

// Payload is a decrypted payload received by the agent.
type Payload struct {
	Type message.PayloadType
	Data []byte
}

// Agent is the remote end of a session.
type Agent struct {
	ID string
	// SSH reports whether the session was started with the SSH document.
	SSH bool
	// In receives payloads in order. It is closed when the session ends.
	In chan Payload

	s       *Server
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	control chan Payload // handshake payloads
	started sync.Once
	Refuse  bool // leave stream data unacknowledged; guarded by mu

	mu       sync.Mutex
	conn     *websocket.Conn
	enc, dec cipher.AEAD
	out      []outgoing
	next     int64
	expected int64
	early    map[int64]*message.Message
	complete bool
	ended    bool
	Response message.HandshakeResponsePayload
}

type outgoing struct {
	seq   int64
	frame []byte
	sent  time.Time
}

// Ended reports whether the session has ended.
func (a *Agent) Ended() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ended
}

// Drain waits until the client acknowledged all payloads.
func (a *Agent) Drain() {
	for a.ctx.Err() == nil {
		a.mu.Lock()
		n := len(a.out)
		a.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// Disconnect drops the websocket.
func (a *Agent) Disconnect() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conn != nil {
		_ = a.conn.CloseNow()
		a.conn = nil
	}
}

// SetRefuse controls whether stream data is rejected, as the real agent does
// while its plugin isn't ready.
func (a *Agent) SetRefuse(refuse bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Refuse = refuse
}

func (a *Agent) serve(conn *websocket.Conn) {
	a.mu.Lock()
	previous := a.conn
	a.conn = conn
	a.mu.Unlock()
	if previous != nil {
		_ = previous.CloseNow() // output only goes to the latest connection
	}
	a.started.Do(func() {
		a.wg.Go(a.resend)
		a.wg.Go(a.run)
	})
	for {
		_, b, err := conn.Read(context.Background())
		if err != nil {
			return
		}
		frames := [][]byte{b}
		if a.s.ToAgent != nil {
			frames = a.s.ToAgent(b)
		}
		for _, frame := range frames {
			var m message.Message
			if err := m.UnmarshalBinary(frame); err != nil {
				panic(err)
			}
			a.handle(&m)
		}
	}
}

// run performs the handshake and executes the handler.
func (a *Agent) run() {
	reason := "handshake failed"
	if err := a.shake(); err != nil {
		reason = err.Error()
	} else {
		reason = a.s.Handler(a.ctx, a)
	}
	// Wait for output to be delivered, as PrepareToCloseChannel does.
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline) && a.ctx.Err() == nil; {
		a.mu.Lock()
		n := len(a.out)
		a.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b, _ := json.Marshal(map[string]any{"MessageType": "channel_closed", "SessionId": a.ID, "SchemaVersion": 1, "Output": reason})
	a.write(frame(message.ChannelClosed, 0, 0, b))
	a.ended = true
	close(a.In)
	a.cancel()
}

func (a *Agent) shake() error {
	if a.s.SkipHandshake {
		a.mu.Lock()
		a.complete = true
		a.mu.Unlock()
		return nil
	}
	properties := a.s.Properties
	if a.SSH {
		properties = map[string]string{"portNumber": "22"} // it has no type
	}
	actions := []map[string]any{{
		"ActionType":       "SessionType",
		"ActionParameters": map[string]any{"SessionType": a.s.SessionType, "Properties": properties},
	}}
	if a.s.KMSKeyID != "" {
		params := map[string]string{"KMSKeyId": a.s.KMSKeyID}
		if a.s.KMSChallenge != "" {
			params["Challenge"] = a.s.KMSChallenge
		}
		actions = append(actions, map[string]any{
			"ActionType":       "KMSEncryption",
			"ActionParameters": params,
		})
	}
	if a.s.ExtraAction != "" {
		actions = append(actions, map[string]any{"ActionType": a.s.ExtraAction, "ActionParameters": nil})
	}
	b, _ := json.Marshal(map[string]any{"AgentVersion": a.s.AgentVersion, "RequestedClientActions": actions})
	a.Send(message.HandshakeRequest, b)
	b, err := a.await(message.HandshakeResponse)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &a.Response); err != nil {
		return err
	}
	for _, action := range a.Response.ProcessedClientActions {
		if action.ActionStatus != message.ActionSuccess {
			return fmt.Errorf("%s failed on client: %s", action.ActionType, action.Error)
		}
		if action.ActionType == message.ActionKMSEncryption {
			fields, _ := action.ActionResult.(map[string]any)
			ack, present := fields["ChallengeAcknowledgement"]
			if a.s.KMSChallenge != "" && ack != true {
				return errors.New("missing KMS challenge acknowledgement")
			}
			if a.s.KMSChallenge == "" && present {
				return errors.New("unexpected KMS challenge acknowledgement")
			}
			result, _ := json.Marshal(action.ActionResult)
			var resp message.KMSEncryptionResponse
			if err := json.Unmarshal(result, &resp); err != nil {
				return err
			}
			key := reversed(resp.KMSCipherTextKey)
			a.mu.Lock()
			a.enc, a.dec = gcm(key[:32]), gcm(key[32:])
			a.mu.Unlock()
		}
	}
	if a.s.KMSKeyID != "" {
		challenge := make([]byte, 64)
		_, _ = rand.Read(challenge)
		b, _ := json.Marshal(map[string]any{"Challenge": seal(a.enc, challenge)})
		a.Send(message.EncChallengeRequest, b)
		if b, err = a.await(message.EncChallengeResponse); err != nil {
			return err
		}
		var resp struct{ Challenge []byte }
		if err := json.Unmarshal(b, &resp); err != nil {
			return err
		}
		if got, err := unseal(a.dec, resp.Challenge); err != nil || string(got) != string(challenge) {
			return errors.New("encryption challenge does not match")
		}
	}
	a.mu.Lock()
	a.complete = true
	a.mu.Unlock()
	b, _ = json.Marshal(map[string]any{"HandshakeTimeToComplete": 1000, "CustomerMessage": "welcome"})
	a.Send(message.HandshakeComplete, b)
	return nil
}

func (a *Agent) await(typ message.PayloadType) ([]byte, error) {
	select {
	case p := <-a.control:
		if p.Type != typ {
			return nil, fmt.Errorf("received payload type %d, want %d", p.Type, typ)
		}
		return p.Data, nil
	case <-a.ctx.Done():
		return nil, a.ctx.Err()
	}
}

func gcm(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func seal(c cipher.AEAD, b []byte) []byte {
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	return append(nonce, c.Seal(nil, nonce, b, nil)...)
}

func unseal(c cipher.AEAD, b []byte) ([]byte, error) {
	if len(b) < 12 {
		return nil, errors.New("short ciphertext")
	}
	return c.Open(nil, b[:12], b[12:], nil)
}

func frame(typ message.Type, seq int64, ptype message.PayloadType, data []byte) []byte {
	b, err := (&message.Message{
		Type: typ, SchemaVersion: 1, CreatedDate: time.Now(), SequenceNumber: seq,
		ID: uuid.New(), PayloadType: ptype, Payload: data,
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	return b
}

// Send queues a payload for the client.
func (a *Agent) Send(typ message.PayloadType, data []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.enc != nil && (typ == message.Output || typ == message.StdErr || typ == message.ExitCode) {
		data = seal(a.enc, data)
	}
	f := frame(message.OutputStreamData, a.next, typ, data)
	a.out = append(a.out, outgoing{a.next, f, time.Now()})
	a.next++
	a.write(f)
}

// SendFrame sends a raw frame to the client.
func (a *Agent) SendFrame(b []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.write(b)
}

func (a *Agent) write(b []byte) {
	if a.conn == nil {
		return
	}
	frames := [][]byte{b}
	if a.s.ToClient != nil {
		frames = a.s.ToClient(b)
	}
	for _, f := range frames {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = a.conn.Write(ctx, websocket.MessageBinary, f)
		cancel()
	}
}

func (a *Agent) resend() {
	for a.ctx.Err() == nil {
		time.Sleep(20 * time.Millisecond)
		a.mu.Lock()
		if len(a.out) > 0 && time.Since(a.out[0].sent) > 100*time.Millisecond {
			a.out[0].sent = time.Now()
			a.write(a.out[0].frame)
		}
		a.mu.Unlock()
	}
}

func (a *Agent) handle(m *message.Message) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ended {
		return // like AWS, stay silent
	}
	switch m.Type {
	case message.Acknowledge:
		var ack map[string]any
		if err := json.Unmarshal(m.Payload, &ack); err != nil || ack["AcknowledgedMessageType"] != "output_stream_data" || ack["AcknowledgedMessageId"] == "" {
			panic(fmt.Sprintf("bad acknowledgement %s", m.Payload))
		}
		seq := int64(ack["AcknowledgedMessageSequenceNumber"].(float64))
		for i, o := range a.out {
			if o.seq == seq {
				copy(a.out[1:i+1], a.out[:i]) // usually i is 0
				a.out = a.out[1:]
				break
			}
		}
	case message.InputStreamData:
		switch {
		case m.SequenceNumber > a.expected:
			a.early[m.SequenceNumber] = m
			a.ack(m)
		case m.SequenceNumber < a.expected:
			a.ack(m)
		case a.Refuse && a.complete:
			// Rejected: not acknowledged, the client has to resend it.
		default:
			a.ack(m)
			for m != nil {
				delete(a.early, a.expected)
				a.expected++
				a.process(m)
				m = a.early[a.expected]
			}
		}
	}
}

func (a *Agent) ack(m *message.Message) {
	b, _ := json.Marshal(map[string]any{
		"AcknowledgedMessageType": m.Type, "AcknowledgedMessageId": m.ID.String(),
		"AcknowledgedMessageSequenceNumber": m.SequenceNumber, "IsSequentialMessage": true,
	})
	a.write(frame(message.Acknowledge, 0, 0, b))
}

func (a *Agent) process(m *message.Message) {
	switch m.PayloadType {
	case message.HandshakeResponse, message.EncChallengeResponse:
		a.control <- Payload{m.PayloadType, m.Payload}
		return
	}
	// The agent discards input that arrives before the handshake is complete.
	if !a.complete || a.ended {
		return
	}
	data := m.Payload
	if a.dec != nil && m.PayloadType == message.Output {
		var err error
		if data, err = unseal(a.dec, data); err != nil {
			panic(err)
		}
	}
	a.In <- Payload{m.PayloadType, data}
}
