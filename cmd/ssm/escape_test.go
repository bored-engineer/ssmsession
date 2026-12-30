package main

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/bored-engineer/ssmsession"
	"github.com/bored-engineer/ssmsession/internal/fakessm"
)

func TestEscapeReader(t *testing.T) {
	for _, tc := range []struct {
		in, want   string
		help       int
		disconnect bool
	}{
		{in: "ls ~/x\r", want: "ls ~/x\r"},
		{in: "~.lost", disconnect: true},
		{in: "ls\r~.lost", want: "ls\r", disconnect: true},
		{in: "ls\n~.", want: "ls\n", disconnect: true},
		{in: "a~.", want: "a~."},
		{in: "~~.", want: "~."},
		{in: "~~~.", want: "~~."},
		{in: "~/bin/x\r", want: "~/bin/x\r"},
		{in: "~\r~.", want: "~\r", disconnect: true},
		{in: "~?~?~.", help: 2, disconnect: true},
		{in: "~?ls ~.", want: "ls ~.", help: 1},
		{in: "ls\r~", want: "ls\r~"},
	} {
		// Keys arrive one by one, pasted text all at once.
		for name, r := range map[string]io.Reader{
			"whole": strings.NewReader(tc.in),
			"bytes": iotest.OneByteReader(strings.NewReader(tc.in)),
			"eof":   iotest.DataErrReader(strings.NewReader(tc.in)),
		} {
			help := 0
			got, err := io.ReadAll(iotest.OneByteReader(&escapeReader{r: r, char: '~', help: func() { help++ }}))
			if string(got) != tc.want || help != tc.help || errors.Is(err, errDisconnected) != tc.disconnect {
				t.Errorf("%s %q = %q, %v with %d helps, want %q, disconnect %v, %d helps",
					name, tc.in, got, err, help, tc.want, tc.disconnect, tc.help)
			}
		}
	}
}

func TestParseEscapeChar(t *testing.T) {
	for s, want := range map[string]byte{"~": '~', "%": '%', "none": 0} {
		if got, err := parseEscapeChar(s); err != nil || got != want {
			t.Errorf("parseEscapeChar(%q) = %q, %v", s, got, err)
		}
	}
	for _, s := range []string{"", "~~", " ", "\r", ".", "?", "é"} {
		if _, err := parseEscapeChar(s); err == nil {
			t.Errorf("parseEscapeChar(%q) succeeded", s)
		}
	}
}

// Disconnecting must end the session without typing exit, and isn't a failure.
func TestEscapeDisconnects(t *testing.T) {
	srv := fakessm.New()
	defer srv.Close()
	srv.Handler = fakessm.Echo
	client := ssmsession.New(aws.Config{Region: "us-east-1"}, func(o *ssmsession.Options) { o.SSM = srv })
	sh, err := client.Shell(t.Context(), &ssmsession.ShellInput{Target: "i-1"})
	if err != nil {
		t.Fatal(err)
	}
	a := &app{stdin: &escapeReader{r: strings.NewReader("~."), char: '~'}, stdout: io.Discard, stderr: io.Discard}
	done := make(chan error, 1)
	go func() { done <- a.pipe(t.Context(), sh, func() { t.Error("handled as the end of the input") }) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("pipe = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("pipe did not return")
	}
	defer srv.Lock()()
	if len(srv.Terminated) != 1 {
		t.Errorf("Terminated = %v, want one session", srv.Terminated)
	}
}

func TestCtrlZReader(t *testing.T) {
	r := ctrlZReader{io.MultiReader(strings.NewReader("vi"))}
	buf := make([]byte, 8)
	for _, want := range []string{"vi", "\x1a"} {
		if n, err := r.Read(buf); err != nil || string(buf[:n]) != want {
			t.Errorf("Read = %q, %v, want %q", buf[:n], err, want)
		}
	}
	if n, err := r.Read(nil); n != 0 {
		t.Errorf("Read into nothing = %d, %v", n, err)
	}
}
