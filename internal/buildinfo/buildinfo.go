// Package buildinfo reports the program version from the Go build info.
package buildinfo

import "runtime/debug"

// Version returns the module version, or "dev" when unavailable.
func Version() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		v := bi.Main.Version
		if v != "" && v != "(devel)" {
			return v
		}
	}
	return "dev"
}

// UserAgent is sent on every upstream request.
func UserAgent() string {
	return "dmarcstep/" + Version() + " (+https://github.com/wkitcheah/dmarcstep)"
}
