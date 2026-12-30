package ssmsession_test

import (
	"strings"
	"testing"

	"github.com/bored-engineer/ssmsession"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
)

func TestConflictingParameters(t *testing.T) {
	srv, client, ctx := newClient(t, nil)
	check := func(name string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), `conflicting document parameter "`+name+`"`) {
			t.Errorf("expected conflict for %s, got %v", name, err)
		}
	}

	for _, values := range [][]string{{"80"}, nil, {}, {"22", "80"}} {
		_, err := client.DialSSH(ctx, &ssmsession.SSHInput{
			Target: target, Parameters: map[string][]string{"portNumber": values},
		})
		check("portNumber", err)
	}
	_, err := client.DialSSH(ctx, &ssmsession.SSHInput{
		Target: target, Port: 2222, Parameters: map[string][]string{"portNumber": {"22"}},
	})
	check("portNumber", err)
	_, err = client.Forward(ctx, &ssmsession.ForwardInput{
		Target: target, Port: 80, Parameters: map[string][]string{"portNumber": {"443"}},
	})
	check("portNumber", err)
	for _, host := range []string{"", "db.internal"} {
		_, err := client.Forward(ctx, &ssmsession.ForwardInput{
			Target: target, Host: host, Port: 80, Parameters: map[string][]string{"host": {"other.internal"}},
		})
		check("host", err)
	}

	params := map[string][]string{"command": {"other"}}
	_, err = client.Shell(ctx, &ssmsession.ShellInput{Target: target, Command: "uname", Parameters: params})
	check("command", err)
	cmd := client.Command(target, "uname")
	cmd.Parameters = params
	check("command", cmd.Run(ctx))
	for merge, separate := range map[bool]string{true: "true", false: "false"} {
		cmd.MergeOutput = merge
		cmd.Parameters = map[string][]string{"separateOutputStream": {separate}}
		check("separateOutputStream", cmd.Run(ctx))
	}
	if len(srv.Started) != 0 {
		t.Errorf("started %d sessions with conflicting parameters", len(srv.Started))
	}
}

func TestMatchingParameters(t *testing.T) {
	srv, client, ctx := newClient(t, port(fakessm.PortProperties))
	params := map[string][]string{"host": {"db.internal"}, "option": {"custom"}}
	f, err := client.Forward(ctx, &ssmsession.ForwardInput{
		Target: target, Port: 5432, Host: "db.internal", DocumentName: "CustomForward", Parameters: params,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if parameter(srv, "host") != "db.internal" || parameter(srv, "portNumber") != "5432" || parameter(srv, "option") != "custom" {
		t.Errorf("unexpected parameters: %v", srv.Started[0].Parameters)
	}
	if _, ok := params["portNumber"]; ok {
		t.Error("modified caller's parameters")
	}
}
