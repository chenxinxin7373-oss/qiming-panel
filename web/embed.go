// Package webassets embeds the built React UI (web/dist/) into the Go
// binary. Build the UI first (`cd web && npm run build`); until then
// web/dist/index.html is a placeholder explaining how to build it.
// go:embed patterns cannot leave the package directory, which is why the
// embed lives here instead of in cmd/master.
package webassets

import "embed"

//go:embed dist
var Dist embed.FS
