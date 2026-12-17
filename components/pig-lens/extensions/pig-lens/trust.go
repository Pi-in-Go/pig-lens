package piglens

import "github.com/Pi-in-Go/PiG/extensions/sdk"

// isProjectExplicitlyTrusted reports whether the host has recorded an explicit
// trusted decision for the current project via ctx.IsProjectTrusted()
// (PiG SDK v0.9.5). Untrusted/refused/undecided states and host/transport
// errors all fail closed as not trusted.
func isProjectExplicitlyTrusted(ctx sdk.Context) bool {
	trusted, err := ctx.IsProjectTrusted()
	if err != nil {
		return false
	}
	return trusted
}
