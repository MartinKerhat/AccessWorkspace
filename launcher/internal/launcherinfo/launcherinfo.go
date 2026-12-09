package launcherinfo

const (
	Version   = "0.7.7"
	ListenURL = "127.0.0.1:47654"

	// RDPTrustPath is the workspace API path exposing the public RDP publisher
	// trust configuration. It is joined onto the workspace base URL the launcher
	// learns at runtime from launch payloads (no host is hardcoded).
	RDPTrustPath = "/api/launcher/rdp-signing/public"

	// RuntimePath is the workspace API path that describes the launcher the
	// workspace expects. Every workspace answers it without sign-in.
	RuntimePath = "/api/launcher/runtime"
)
