// Package fsutil holds the file modes osintmap uses for everything it writes.
// Investigation data (snapshots, evidence, reports, caches) may contain
// sensitive findings, so it is private to the current user by default.
// On Windows the permission bits are largely ignored by the OS; the files
// inherit the ACL of the parent directory.
package fsutil

import "os"

const (
	// DirMode is used for every directory osintmap creates.
	DirMode os.FileMode = 0o700
	// FileMode is used for every file osintmap creates.
	FileMode os.FileMode = 0o600
)
