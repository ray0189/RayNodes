package ops

import (
	"os"
	"syscall"
)

// rootOnlyWritable: owned by root and not group/world writable (tests may
// relax the owner check by setting restoreOwnerUID).
func rootOnlyWritable(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == restoreOwnerUID && fi.Mode().Perm()&0o022 == 0
}

var restoreOwnerUID = 0
