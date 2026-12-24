//go:build windows

package cli

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}
