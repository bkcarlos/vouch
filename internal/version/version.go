package version

import (
	"fmt"
	"runtime/debug"
)

// Build-time metadata injected via -ldflags.
var (
	Version   = "dev"
	Commit    = ""
	BuildTime = ""
)

func init() {
	if Commit != "" && BuildTime != "" {
		return
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		fillDefaults()
		return
	}
	var rev, vcsTime string
	var dirty bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.time":
			vcsTime = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if Commit == "" && rev != "" {
		if len(rev) > 7 {
			rev = rev[:7]
		}
		if dirty {
			rev += "-dirty"
		}
		Commit = rev
	}
	if BuildTime == "" && vcsTime != "" {
		BuildTime = vcsTime
	}
	fillDefaults()
}

func fillDefaults() {
	if Version == "" {
		Version = "dev"
	}
	if Commit == "" {
		Commit = "unknown"
	}
	if BuildTime == "" {
		BuildTime = "unknown"
	}
}

// String returns a human-readable single-line version banner.
func String() string {
	return fmt.Sprintf("vouch %s (commit %s, built %s)", Version, Commit, BuildTime)
}
