package piglens

import "github.com/MichaelKinsy/PiG/extensions/sdk"

// isProjectExplicitlyTrusted reports whether the host has recorded an explicit
// "trusted" decision for the current project via ctx.ProjectTrustState()
// (pig additive D668). Refused, undecided, unknown states, and host/transport
// errors (including older hosts that do not implement projectTrustState) are
// all treated as not trusted.
func isProjectExplicitlyTrusted(ctx sdk.Context) bool {
	state, err := ctx.ProjectTrustState()
	if err != nil {
		return false
	}
	return state == sdk.ProjectTrustStateTrusted
}
