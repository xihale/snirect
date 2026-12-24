//go:build linux

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func buildDBusReply(replySerial uint32) []byte {
	var fields bytes.Buffer
	// Header field 5 (REPLY_SERIAL), variant "u"
	padTo8(&fields)
	fields.WriteByte(dbusHeaderReplySerial)
	fields.WriteByte(1)
	fields.WriteByte('u')
	fields.WriteByte(0)
	padTo4(&fields)
	_ = binary.Write(&fields, binary.LittleEndian, replySerial)

	var pkt bytes.Buffer
	pkt.WriteByte('l')
	pkt.WriteByte(dbusMsgMethodReturn)
	pkt.WriteByte(0)
	pkt.WriteByte(1)
	_ = binary.Write(&pkt, binary.LittleEndian, uint32(0)) // bodyLen
	_ = binary.Write(&pkt, binary.LittleEndian, uint32(100+replySerial))
	_ = binary.Write(&pkt, binary.LittleEndian, uint32(fields.Len()))
	pkt.Write(fields.Bytes())
	padTo8(&pkt)
	return pkt.Bytes()
}

func buildPrepareForSleepSignal(serial uint32, sleeping bool) []byte {
	var fields bytes.Buffer
	appendDBusHeaderFieldString(&fields, dbusHeaderPath, "o", "/org/freedesktop/login1")
	appendDBusHeaderFieldString(&fields, dbusHeaderInterface, "s", "org.freedesktop.login1.Manager")
	appendDBusHeaderFieldString(&fields, dbusHeaderMember, "s", "PrepareForSleep")
	appendDBusHeaderFieldSignature(&fields, dbusHeaderSignature, "b")

	var body bytes.Buffer
	var v uint32
	if sleeping {
		v = 1
	}
	_ = binary.Write(&body, binary.LittleEndian, v)

	var pkt bytes.Buffer
	pkt.WriteByte('l')
	pkt.WriteByte(dbusMsgSignal)
	pkt.WriteByte(0)
	pkt.WriteByte(1)
	_ = binary.Write(&pkt, binary.LittleEndian, uint32(body.Len()))
	_ = binary.Write(&pkt, binary.LittleEndian, serial)
	_ = binary.Write(&pkt, binary.LittleEndian, uint32(fields.Len()))
	pkt.Write(fields.Bytes())
	padTo8(&pkt)
	pkt.Write(body.Bytes())
	return pkt.Bytes()
}

func TestLinuxLogindDBus_PrepareForSleepEvents(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "system_bus_socket")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()

		br := bufio.NewReader(conn)
		// Expect leading NUL byte + AUTH EXTERNAL ...
		nul, err := br.ReadByte()
		if err != nil || nul != 0 {
			serverErr <- err
			return
		}
		authLine, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(authLine, "AUTH EXTERNAL ") {
			serverErr <- err
			return
		}
		if _, err := conn.Write([]byte("OK deadbeef\r\n")); err != nil {
			serverErr <- err
			return
		}
		beginLine, err := br.ReadString('\n')
		if err != nil || strings.TrimSpace(beginLine) != "BEGIN" {
			serverErr <- err
			return
		}

		// Read Hello (serial 1) and reply.
		msg1, err := dbusReadMessage(br)
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := conn.Write(buildDBusReply(msg1.serial)); err != nil {
			serverErr <- err
			return
		}

		// Read AddMatch (serial 2) and reply.
		msg2, err := dbusReadMessage(br)
		if err != nil {
			serverErr <- err
			return
		}
		if _, err := conn.Write(buildDBusReply(msg2.serial)); err != nil {
			serverErr <- err
			return
		}

		// Emit PrepareForSleep(true) followed by PrepareForSleep(false).
		if _, err := conn.Write(buildPrepareForSleepSignal(10, true)); err != nil {
			serverErr <- err
			return
		}
		if _, err := conn.Write(buildPrepareForSleepSignal(11, false)); err != nil {
			serverErr <- err
			return
		}

		// Keep connection open until client closes.
		_, _ = br.ReadByte()
		serverErr <- nil
	}()

	ctx, cancel := context.WithCancel(context.Background())
	w := &linuxLifecycleWatcher{
		events: make(chan LifecycleEvent, 8),
		cancel: cancel,
	}
	closeDBus, err := w.startLogindDBus(ctx, sockPath)
	if err != nil {
		t.Fatalf("startLogindDBus: %v", err)
	}
	w.closers = append(w.closers, closeDBus)

	expectEvent := func(want LifecycleEvent) {
		t.Helper()
		select {
		case got := <-w.Events():
			if got != want {
				t.Fatalf("expected %s, got %s", want, got)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s", want)
		}
	}

	expectEvent(EventSleep)
	expectEvent(EventWake)

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatalf("mock dbus server error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mock dbus server did not exit after Close")
	}
}

func TestHasRelevantNetlinkEvent(t *testing.T) {
	makeMsg := func(msgType uint16) []byte {
		var buf [syscall.NLMSG_HDRLEN]byte
		binary.LittleEndian.PutUint32(buf[0:4], syscall.NLMSG_HDRLEN)
		binary.LittleEndian.PutUint16(buf[4:6], msgType)
		return buf[:]
	}

	for _, tc := range []struct {
		name string
		raw  []byte
		want bool
	}{
		{"RTM_NEWLINK", makeMsg(unix.RTM_NEWLINK), true},
		{"RTM_DELLINK", makeMsg(unix.RTM_DELLINK), true},
		{"RTM_NEWADDR", makeMsg(unix.RTM_NEWADDR), true},
		{"RTM_DELADDR", makeMsg(unix.RTM_DELADDR), true},
		{"RTM_NEWROUTE", makeMsg(unix.RTM_NEWROUTE), true},
		{"RTM_DELROUTE", makeMsg(unix.RTM_DELROUTE), true},
		{"NLMSG_NOOP", makeMsg(unix.NLMSG_NOOP), false},
		{"truncated", []byte{1, 2, 3}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasRelevantNetlinkEvent(tc.raw); got != tc.want {
				t.Fatalf("hasRelevantNetlinkEvent(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestSystemDBusAddress(t *testing.T) {
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "")
	if got := systemDBusAddress(); got != defaultSystemDBusPath {
		t.Fatalf("default path = %q, want %q", got, defaultSystemDBusPath)
	}

	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/custom.sock,guid=1234")
	if got := systemDBusAddress(); got != "/tmp/custom.sock" {
		t.Fatalf("unix path = %q, want /tmp/custom.sock", got)
	}

	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "tcp:host=127.0.0.1;unix:abstract=/tmp/dbus-abs")
	if got := systemDBusAddress(); got != "@/tmp/dbus-abs" {
		t.Fatalf("abstract path = %q, want @/tmp/dbus-abs", got)
	}
}

func TestLinuxLifecycleWatcher_StartAndClose(t *testing.T) {
	// Point D-Bus at a nonexistent path to exercise partial degradation:
	// NETLINK_ROUTE should still initialize and close cleanly without hanging.
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "missing.sock"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	w, err := startLifecycleWatcher(ctx)
	if err != nil {
		t.Fatalf("expected NETLINK_ROUTE watcher to start even without D-Bus, got error: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	// Second Close must be a safe no-op.
	if err := w.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}
