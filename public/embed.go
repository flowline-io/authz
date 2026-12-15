// Package public embeds offline static assets via embed.FS (zero Node.js build chain).
package public

import "embed"

//go:embed css img js
var FS embed.FS
