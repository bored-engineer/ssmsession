package ssmsession

import (
	"context"
	"net/http"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

func TestVersionFrom(t *testing.T) {
	module := func(version string, replace *debug.Module) *debug.Module {
		return &debug.Module{Path: modulePath, Version: version, Replace: replace}
	}
	for name, tt := range map[string]struct {
		info *debug.BuildInfo
		want string
	}{
		"no build info": {nil, "devel"},
		"dependency":    {&debug.BuildInfo{Deps: []*debug.Module{{Path: "other", Version: "v9.0.0"}, module("v1.2.3", nil)}}, "v1.2.3"},
		"replaced":      {&debug.BuildInfo{Deps: []*debug.Module{module("v1.2.3", &debug.Module{Path: "../"})}}, "devel"},
		"main":          {&debug.BuildInfo{Main: *module("v1.2.3", nil)}, "v1.2.3"},
		"main devel":    {&debug.BuildInfo{Main: *module("(devel)", nil)}, "devel"},
		"missing":       {&debug.BuildInfo{Main: debug.Module{Path: "other", Version: "v9.0.0"}}, "devel"},
	} {
		if got := versionFrom(tt.info); got != tt.want {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUserAgent(t *testing.T) {
	var got []*http.Request
	hc := &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		got = append(got, r)
		return &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})}
	cfg := aws.Config{
		Region:      "us-west-2",
		Credentials: credentials.NewStaticCredentialsProvider("AKID", "SECRET", ""),
		HTTPClient:  hc,
		Retryer:     func() aws.Retryer { return aws.NopRetryer{} },
	}
	for name, optFn := range map[string]func(*Options){
		"default clients": func(*Options) {},
		"own clients":     func(o *Options) { o.SSM, o.KMS = ssm.NewFromConfig(cfg), kms.NewFromConfig(cfg) },
	} {
		t.Run(name, func(t *testing.T) {
			got = nil
			ctx := t.Context()
			c := New(cfg, optFn, func(o *Options) { o.HTTPClient = hc })
			conn := &connector{client: c, id: "id", clientID: "client", url: "wss://example.com/"}
			for name, call := range map[string]func(context.Context) error{
				"StartSession": func(ctx context.Context) error {
					_, err := c.startAny(ctx, &ssm.StartSessionInput{Target: aws.String("i")})
					return err
				},
				"ResumeSession":    func(ctx context.Context) error { _, err := conn.resume(ctx); return err },
				"TerminateSession": func(ctx context.Context) error { return (&session{client: c, id: "id"}).terminate(ctx) },
				"GenerateDataKey":  func(ctx context.Context) error { _, _, err := c.dataKey("id", "i")(ctx, "key", ""); return err },
				"websocket":        func(ctx context.Context) error { _, err := conn.connect(ctx, false); return err },
			} {
				n := len(got)
				if err := call(ctx); err == nil || len(got) != n+1 {
					t.Errorf("%s: %d requests, %v", name, len(got)-n, err)
					continue
				}
				ua := got[n].Header.Get("User-Agent")
				if want := userAgent(); strings.Count(ua, want) != 1 || !strings.Contains(ua, "(+https://github.com/bored-engineer/ssmsession)") {
					t.Errorf("%s: user agent %q, want %q", name, ua, want)
				}
				if auth := got[n].Header.Get("Authorization"); auth == "" || strings.Contains(auth, "user-agent") {
					t.Errorf("%s: authorization %q", name, auth)
				}
			}
		})
	}
}

func TestAnonymousCredentialsNotSigned(t *testing.T) {
	var got *http.Request
	hc := &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		got = r
		return &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})}
	c := New(aws.Config{Region: "us-west-2", Credentials: aws.AnonymousCredentials{}}, func(o *Options) { o.HTTPClient = hc })
	conn := &connector{client: c, id: "id", clientID: "client", url: "wss://example.com/"}
	_, _ = conn.connect(t.Context(), false)
	if got == nil {
		t.Fatal("no request was made")
	}
	if auth := got.Header.Get("Authorization"); auth != "" {
		t.Errorf("anonymous request was signed: %q", auth)
	}
}
