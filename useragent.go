package ssmsession

import (
	"runtime/debug"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

const (
	modulePath    = "github.com/bored-engineer/ssmsession"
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

// These add the library to the user agent of API calls. They are passed to
// every call, which includes those of clients provided by the caller.

func ssmUserAgent(o *ssm.Options) {
	o.APIOptions = append(o.APIOptions, middleware.AddUserAgentKeyValue(userAgentName, moduleVersion()))
}

func kmsUserAgent(o *kms.Options) {
	o.APIOptions = append(o.APIOptions, middleware.AddUserAgentKeyValue(userAgentName, moduleVersion()))
}
