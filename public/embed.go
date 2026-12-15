// Package public 通过 embed.FS 内嵌离线静态资源（零 Node.js 构建链）。
package public

import "embed"

//go:embed css img js
var FS embed.FS
