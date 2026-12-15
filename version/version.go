// Package version provides build version information.
package version

import "runtime"

var (
	Version   = "0.1.0"
	GitCommit = "unknown"
	BuildTime = "unknown"
)

func GoVersion() string { return runtime.Version() }
