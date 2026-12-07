package frontend

import "embed"

// FS holds the web UI assets shared by the desktop app (Wails) and the
// web server.
//
//go:embed index.html style.css app.js logo.svg
var FS embed.FS
