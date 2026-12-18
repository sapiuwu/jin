// Package version holds the build's semantic version, shared by the banner
// and the self-update check.
package version

// Version is the current release of Jin. It is a var (not a const) so the
// build can override it with:
//
//	-ldflags "-X github.com/aliftech/jin/internal/version.Version=2.8.0"
//
// build.sh and the Dockerfile feed this from the JIN_VERSION value in .env,
// which is the single source of truth. The value below is only a fallback
// used by `go run` / `go test`; keep it in sync with .env.
var Version = "2.8.0"

