# go-ssm

A Go client for [AWS Systems Manager Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html).
It speaks the data channel protocol natively: the `session-manager-plugin` binary is not needed, and nothing in the
library prints, handles signals or exits the process.

> **Status:** early, the API may change. Tested against an in-process imitation of the service and agent, and against
> Amazon Linux 2023 and Windows Server 2022 instances with agent 3.3.5828.0, with and without KMS encryption, and
> against agents from 2.3.662.0 to 3.1.1575.0 on Amazon Linux 2. Also tested against a hybrid-activated Linux node and
> an ECS task on Fargate, but not against macOS.

```go
import ssmsession "github.com/bored-engineer/go-ssm"

client := ssmsession.New(cfg) // an aws.Config

// Run a command, like os/exec. Failures are reported as *ssmsession.ExitError.
out, err := client.Command("i-0123456789abcdef0", "uname -a").Output(ctx)

// Forward a port. Each connection is a net.Conn, multiplexed over one session.
fwd, err := client.Forward(ctx, &ssmsession.ForwardInput{Target: "i-0123456789abcdef0", Host: "db.internal", Port: 5432})
defer fwd.Close()
conn, err := fwd.Dial(ctx)
err = fwd.Serve(ctx, listener) // or accept from any net.Listener

// Connect to sshd, for use with ssh.NewClientConn.
conn, err = client.DialSSH(ctx, &ssmsession.SSHInput{Target: "i-0123456789abcdef0"})

// Open an interactive shell, an io.ReadWriteCloser with Resize.
sh, err := client.Shell(ctx, &ssmsession.ShellInput{Target: "i-0123456789abcdef0", Cols: 80, Rows: 24})
```

[examples/ssm](examples/ssm/main.go) is a small CLI with `shell`, `exec`, `forward` and `ssh` commands.

## Packages

| Package | Purpose |
| --- | --- |
| `ssmsession` (root) | Shells, commands, port forwarding and SSH |
| `datachannel` | Reliable stream over websockets: handshake, retransmission, encryption, reconnection |
| `message` | Wire format, without I/O |

## Targets

| Node | Target |
| --- | --- |
| EC2 instance | `i-0123456789abcdef0` |
| Hybrid-activated node | `mi-0123456789abcdef0` |
| ECS container | `ecs:<cluster>_<task ID>_<runtime ID>`, for tasks started with ECS Exec enabled |

The runtime ID of a container is returned by `ecs:DescribeTasks`.

## Capabilities

| Session Manager feature | Supported |
| --- | --- |
| Shell (`Standard_Stream`), including agents that skip the handshake | yes |
| Interactive commands (`AWS-StartInteractiveCommand`) | yes |
| Non-interactive commands, with separate stderr and exit status | yes |
| Port forwarding to the node or a remote host, multiplexed | yes |
| Port forwarding with agents up to 3.0.196.0 (one connection at a time) | yes |
| Local Unix sockets | yes, `Serve` accepts any `net.Listener` |
| SSH (`AWS-StartSSHSession`), including to Windows | yes |
| Custom session documents and parameters | yes, on every input or with `Client.Start` |
| KMS encryption | yes |
| Resuming after connection loss (`ResumeSession`) | yes |
| SigV4 signed `OpenDataChannel` | yes |
| Signals for non-interactive commands | no, cancelling the context ends the command |
| Resolving targets from tags, names or IP addresses | no |
| Drop-in replacement of the plugin for the AWS CLI | no |

## Agent versions

| Feature | Minimum agent version | Enforced by |
| --- | --- | --- |
| Shell | 2.3.68.0 (oldest tested: 2.3.662.0) | |
| KMS encryption | 2.3.539.0 (oldest tested: 3.3.5828.0) | |
| Interactive commands | 2.3.668.0 (oldest tested: 2.3.672.0) | AWS |
| SSH | 2.3.672.0 | AWS |
| Port forwarding, one connection at a time | 2.3.714.0 | this library, AWS accepts 2.3.672.0 |
| Port forwarding, multiplexed | 3.0.222.0 | selected automatically |
| Port forwarding to a remote host | 3.1.1374.0 | AWS |
| Non-interactive commands with `MergeOutput` | 3.0.1124.0 | AWS |
| Non-interactive commands with separate stderr and exit status | 3.1.1511.0 | AWS |

Versions are from the agent's [release notes](https://github.com/aws/amazon-ssm-agent/blob/mainline/RELEASENOTES.md)
and were tested on both sides of each limit, except where an oldest tested version is given. The release notes list
remote hosts for 3.1.1188.0 already, but AWS rejects it. For limits enforced by AWS, starting a session fails with
a `BadRequest` error that names the missing feature.

## Limitations of the protocol

- Non-interactive commands have no stdin, and the agent treats their output as UTF-8: encode binary data.
- Port forwarding has no half-close. The agent closes the destination once the client stops sending.
- The agent does not say which connection it failed to establish, so `ErrConnectionRefused` may be attributed to
  another connection opened at the same time.
- Agents up to 3.0.196.0 end a port forwarding session if the destination refuses a connection.
- In ECS tasks, the agent disappears without a message if the destination of an SSH session refuses the connection. The
  client only gives up after about a minute, so set a read deadline on the connection.
- On Windows, sessions started at the same time on one node may fail with "The user name or password is incorrect",
  because the agent resets the password of `ssm-user` whenever a session starts. Start them one after another.
- If a session ends while the client is disconnected, the remaining output and exit status are lost. This is reported
  as `datachannel.ErrEnded`.
- Data is paced to about 1 MB/s per direction, like the official plugin does.

## Differences from the official plugin

- Local listeners belong to the caller. The node can't influence what is listened on, and a session of an unexpected
  type is rejected.
- Senders block when too many messages are unacknowledged, where the plugin drops the oldest one.
- Duplicates are acknowledged again, and everything outstanding is resent after a reconnect.
- Tokens are only sent over TLS, or to loopback addresses.

## IAM permissions

`ssm:StartSession`, `ssm:ResumeSession` and `ssm:TerminateSession`, plus `kms:GenerateDataKey` if sessions are
encrypted. Policies may also require `ssmmessages:OpenDataChannel`.

## Testing

`go test ./...` needs no AWS access. To test against a running Linux node, which starts sessions on it:

```bash
cd examples && SSM_TEST_TARGET=i-0123456789abcdef0 go test -v ./live
```

Windows nodes and KMS encryption need the additional variables described in
[examples/live/live_test.go](examples/live/live_test.go).

## License

[MIT](LICENSE)
