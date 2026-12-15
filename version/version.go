// Package version 提供构建版本信息。
package version

import "runtime"

var (
	Version   = "0.1.0"
	GitCommit = "unknown"
	BuildTime = "unknown"
)

func GoVersion() string { return runtime.Version() }
