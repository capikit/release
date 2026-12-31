//go:build unix

package autoupdate

import "syscall"

const syscallNoFollow = syscall.O_NOFOLLOW
