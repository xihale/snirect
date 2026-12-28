// Package color holds the ANSI color/style escape sequences and central color
// policy shared by the logger console handler and CLI commands.
package color

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

// Mode controls how ANSI color output is resolved.
type Mode string

const (
	ModeAuto   Mode = "auto"
	ModeAlways Mode = "always"
	ModeNever  Mode = "never"
)

// enabled controls whether ANSI escapes are emitted. Stored atomically so
// concurrent goroutines (such as logger consoleHandler.Handle) can read it
// safely without locking.
var enabled atomic.Bool

func init() {
	SetMode(ModeAuto)
}

// ParseMode validates and normalizes a color mode string.
func ParseMode(raw string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(raw))) {
	case ModeAuto:
		return ModeAuto, nil
	case ModeAlways:
		return ModeAlways, nil
	case ModeNever:
		return ModeNever, nil
	default:
		return "", fmt.Errorf("invalid color mode %q: must be one of auto, always, never", raw)
	}
}

// SetMode updates the global color state according to the given policy mode.
func SetMode(mode Mode) {
	enabled.Store(resolveEnabled(mode, os.Getenv, isTerminalFile(os.Stdout)))
}

// Configure parses raw as a Mode and applies it to the global color state.
func Configure(raw string) error {
	mode, err := ParseMode(raw)
	if err != nil {
		return err
	}
	SetMode(mode)
	return nil
}

// IsTerminal reports whether f is attached to an interactive terminal.
func IsTerminal(f *os.File) bool {
	return isTerminalFile(f)
}

// resolveEnabled evaluates color enablement with precedence:
//  1. Explicit mode: always -> true, never -> false.
//  2. Non-empty NO_COLOR -> false.
//  3. Non-empty FORCE_COLOR or CLICOLOR_FORCE -> true.
//  4. TERM == "dumb" -> false.
//  5. Terminal status of stdout (isTTY).
func resolveEnabled(mode Mode, getenv func(string) string, isTTY bool) bool {
	switch mode {
	case ModeAlways:
		return true
	case ModeNever:
		return false
	}

	if getenv("NO_COLOR") != "" {
		return false
	}
	if getenv("FORCE_COLOR") != "" || getenv("CLICOLOR_FORCE") != "" {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(getenv("TERM")), "dumb") {
		return false
	}
	return isTTY
}

// ANSI escape sequences.
const (
	Reset  = "\033[0m"
	Bold   = "\033[1m"
	Red    = "\033[31m"
	Green  = "\033[32m"
	Yellow = "\033[33m"
	Blue   = "\033[34m"
	Cyan   = "\033[36m"
	Gray   = "\033[90m"
)

// If returns code when color output is enabled, "" otherwise. Wrap a fragment
// with it: fmt.Printf("%slabel%s", If(Bold), If(Reset)).
func If(code string) string {
	if !enabled.Load() {
		return ""
	}
	return code
}

// Enabled reports whether color output is on.
func Enabled() bool { return enabled.Load() }
