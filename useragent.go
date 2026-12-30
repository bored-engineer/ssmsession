package ssmsession

import (
	"context"
	"runtime/debug"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	smithymw "github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

const (
	modulePath    = "github.com/bored-engineer/ssmsession"
	repoURL       = "https://" + modulePath
	userAgentName = "ssmsession"
)

// moduleVersion returns the version of this module in the running program.
var moduleVersion = sync.OnceValue(func() string {
	info, _ := debug.ReadBuildInfo()
	return versionFrom(info)
})

func versionFrom(info *debug.BuildInfo) string {
	if info != nil {
		for _, m := range append(info.Deps, &info.Main) {
			if m.Path == modulePath && m.Replace == nil && m.Version != "" && m.Version != "(devel)" {
				return m.Version
			}
		}
	}
	return "devel"
}

func userAgent() string {
	return userAgentName + "/" + moduleVersion() + " (+" + repoURL + ")"
}

// These add the library to the user agent of API calls. They are passed to
// every call, which includes those of clients provided by the caller.
// We use a build middleware rather than middleware.AddUserAgentKeyValue because
// the SDK's helper replaces URL punctuation (':', '/', '(', ')') with '-'.

func ssmUserAgent(o *ssm.Options) {
	o.APIOptions = append(o.APIOptions, addUserAgent)
}

func kmsUserAgent(o *kms.Options) {
	o.APIOptions = append(o.APIOptions, addUserAgent)
}

func addUserAgent(stack *smithymw.Stack) error {
	if err := middleware.AddRequestUserAgentMiddleware(stack); err != nil {
		return err
	}
	const id = "ssmsessionUserAgent"
	if _, ok := stack.Build.Get(id); ok {
		return nil
	}
	return stack.Build.Add(smithymw.BuildMiddlewareFunc(id, func(
		ctx context.Context, in smithymw.BuildInput, next smithymw.BuildHandler,
	) (smithymw.BuildOutput, smithymw.Metadata, error) {
		if req, ok := in.Request.(*smithyhttp.Request); ok {
			ua := userAgent()
			if cur := req.Header.Get("User-Agent"); cur == "" {
				req.Header.Set("User-Agent", ua)
			} else if !strings.Contains(cur, ua) {
				req.Header.Set("User-Agent", cur+" "+ua)
			}
		}
		return next.HandleBuild(ctx, in)
	}), smithymw.After)
}
