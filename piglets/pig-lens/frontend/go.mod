module github.com/Pi-in-Go/pig-lens/piglets/pig-lens/frontend

go 1.26.0

// PiG resolves this requirement to the version-matched staged SDK at build time.
require github.com/Pi-in-Go/PiG/extensions/sdk v0.9.6

require (
	github.com/MichaelKinsy/pigpen/piglets/pig-tern/frontend v0.0.0-20261231190005-0bd69f8cc46f
	github.com/stencil-hq/tern/sdk/go/tern v1.0.1
)

require (
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/term v0.46.0 // indirect
	golang.org/x/text v0.35.0 // indirect
)
