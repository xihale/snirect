//go:build darwin

package cli

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	return err == nil
}
