package fakessm

import (
	"bytes"
	"context"
	"io"
	"net"
	"time"

	"github.com/bored-engineer/ssmsession/internal/message"
	"github.com/xtaci/smux"
)

// PortProperties are the handshake properties of port forwarding documents.
var PortProperties = map[string]string{"portNumber": "80", "type": "LocalPortForwarding"}

// Echo returns input as output until it receives an EOT byte.
func Echo(ctx context.Context, a *Agent) string {
	for {
		select {
		case <-ctx.Done():
			return ""
		case p := <-a.In:
			if p.Type != message.Output {
				continue
			}
			data, eot := bytes.CutSuffix(p.Data, []byte{4})
			if len(data) > 0 {
				a.Send(message.Output, data)
			}
			if eot {
				return ""
			}
		}
	}
}

func flag(f message.FlagValue) []byte {
	b, _ := f.MarshalBinary()
	return b
}

// Mux mirrors the agent's MuxPortSession, connecting to addr.
func Mux(addr string) func(context.Context, *Agent) string {
	return func(ctx context.Context, a *Agent) string {
		local, remote := net.Pipe()
		defer local.Close()
		cfg := smux.DefaultConfig()
		cfg.KeepAliveDisabled = true
		server, err := smux.Server(remote, cfg)
		if err != nil {
			return err.Error()
		}
		defer server.Close()
		go func() {
			buf := make([]byte, 1024)
			for {
				n, err := local.Read(buf)
				if err != nil {
					return
				}
				a.Send(message.Output, bytes.Clone(buf[:n]))
				time.Sleep(50 * time.Microsecond)
			}
		}()
		go func() {
			for {
				stream, err := server.AcceptStream()
				if err != nil {
					return
				}
				conn, err := net.Dial("tcp", addr)
				if err != nil {
					a.Send(message.Flag, flag(message.ConnectToPortError))
					stream.Close()
					continue
				}
				go func() { io.Copy(stream, conn); stream.Close() }()
				go func() { io.Copy(conn, stream); conn.Close() }()
			}
		}()
		for {
			select {
			case <-ctx.Done():
				return ""
			case p := <-a.In:
				switch {
				case p.Type == message.Output:
					local.Write(p.Data)
				case p.Type == message.Flag && bytes.Equal(p.Data, flag(message.TerminateSession)):
					return ""
				}
			}
		}
	}
}

// Basic mirrors the agent's BasicPortSession, connecting to addr. If once is
// set or the SSH document is used, the session ends with the connection.
func Basic(addr string, once bool) func(context.Context, *Agent) string {
	return func(ctx context.Context, a *Agent) string {
		once := once || a.SSH
		eof := make(chan struct{})
		dial := func() (net.Conn, error) {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				return nil, err
			}
			go func() {
				buf := make([]byte, 1024)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						if once {
							close(eof)
						}
						return
					}
					a.Send(message.Output, bytes.Clone(buf[:n]))
				}
			}()
			return conn, nil
		}
		conn, err := dial()
		if err != nil {
			return "Unable to connect to specified port: " + err.Error()
		}
		defer func() { conn.Close() }()
		connected := true
		for {
			select {
			case <-ctx.Done():
				return ""
			case <-eof:
				return ""
			case p := <-a.In:
				switch {
				case p.Type == message.Output:
					if !connected {
						if conn, err = dial(); err != nil {
							return "" // unlike above, no reason is given
						}
						connected = true
					}
					conn.Write(p.Data)
				case bytes.Equal(p.Data, flag(message.DisconnectToPort)):
					conn.Close()
					connected = false
				case bytes.Equal(p.Data, flag(message.TerminateSession)):
					return ""
				}
			}
		}
	}
}
