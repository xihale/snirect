//go:build darwin

package cli

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHasRelevantDarwinRouteEvent(t *testing.T) {
	makeMsg := func(version, msgType byte) []byte {
		buf := make([]byte, 8)
		binary.LittleEndian.PutUint16(buf[0:2], uint16(len(buf)))
		buf[2] = version
		buf[3] = msgType
		return buf
	}

	for _, tc := range []struct {
		name string
		raw  []byte
		want bool
	}{
		{"RTM_ADD", makeMsg(unix.RTM_VERSION, unix.RTM_ADD), true},
		{"RTM_DELETE", makeMsg(unix.RTM_VERSION, unix.RTM_DELETE), true},
		{"RTM_CHANGE", makeMsg(unix.RTM_VERSION, unix.RTM_CHANGE), true},
		{"RTM_NEWADDR", makeMsg(unix.RTM_VERSION, unix.RTM_NEWADDR), true},
		{"RTM_DELADDR", makeMsg(unix.RTM_VERSION, unix.RTM_DELADDR), true},
		{"RTM_IFINFO", makeMsg(unix.RTM_VERSION, unix.RTM_IFINFO), true},
		{"RTM_IFINFO2 dropped", makeMsg(unix.RTM_VERSION, unix.RTM_IFINFO2), false},
		{"wrong RTM_VERSION", makeMsg(unix.RTM_VERSION+1, unix.RTM_ADD), false},
		{"truncated", []byte{4, 0, unix.RTM_VERSION}, false},
		{"RTM_IFINFO2 followed by RTM_NEWADDR", append(makeMsg(unix.RTM_VERSION, unix.RTM_IFINFO2), makeMsg(unix.RTM_VERSION, unix.RTM_NEWADDR)...), true},
		{"two RTM_IFINFO2 messages", append(makeMsg(unix.RTM_VERSION, unix.RTM_IFINFO2), makeMsg(unix.RTM_VERSION, unix.RTM_IFINFO2)...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasRelevantDarwinRouteEvent(tc.raw); got != tc.want {
				t.Fatalf("hasRelevantDarwinRouteEvent(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
