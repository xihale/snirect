//go:build linux

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xihale/snirect/internal/logger"
	"golang.org/x/sys/unix"
)

const (
	defaultSystemDBusPath     = "/run/dbus/system_bus_socket"
	dbusHandshakeTimeout      = 5 * time.Second
	maxDBusMessageSize        = 1 << 20 // 1 MiB safety cap
	linuxResolvConfPath       = "/etc/resolv.conf"
	systemdResolvedResolvPath = "/run/systemd/resolve/resolv.conf"
)

var (
	// netlinkPollFn and netlinkRecvfromFn are overridden in Linux unit tests
	// to verify poll error and ENOBUFS handling deterministically.
	netlinkPollFn     = unix.Poll
	netlinkRecvfromFn = unix.Recvfrom
)

func isNoRouteError(err error) bool {
	return errors.Is(err, unix.ENETUNREACH) ||
		errors.Is(err, unix.EHOSTUNREACH) ||
		errors.Is(err, unix.EAFNOSUPPORT) ||
		errors.Is(err, unix.EADDRNOTAVAIL) ||
		errors.Is(err, unix.ENETDOWN) ||
		errors.Is(err, unix.EHOSTDOWN) ||
		errors.Is(err, unix.EPROTONOSUPPORT)
}

func readSystemDNSConfig(_ ...string) ([]string, error) {
	var entries []string
	data, err := os.ReadFile(linuxResolvConfPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else {
		entries = append(entries, parseResolvConf(data)...)
	}

	// When systemd-resolved manages /etc/resolv.conf via the 127.0.0.53 stub,
	// upstream DNS server switches are reflected in /run/systemd/resolve/resolv.conf.
	if resolvedData, rerr := os.ReadFile(systemdResolvedResolvPath); rerr == nil {
		for _, entry := range parseResolvConf(resolvedData) {
			entries = append(entries, "resolved:"+entry)
		}
	}
	return entries, nil
}

type linuxLifecycleWatcher struct {
	events    chan LifecycleEvent
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closers   []func() error
}

func startLifecycleWatcher(ctx context.Context) (lifecycleWatcher, error) {
	watchCtx, cancel := context.WithCancel(ctx)
	w := &linuxLifecycleWatcher{
		events: make(chan LifecycleEvent, 16),
		cancel: cancel,
	}

	var errs []error
	started := 0

	if closeNL, err := w.startNetlink(watchCtx); err != nil {
		logger.Control().Warn("Linux NETLINK_ROUTE watcher failed to initialize", "error", err)
		errs = append(errs, fmt.Errorf("netlink: %w", err))
	} else {
		w.closers = append(w.closers, closeNL)
		started++
	}

	if closeDBus, err := w.startLogindDBus(watchCtx, systemDBusAddress()); err != nil {
		logger.Control().Warn("Linux systemd-logind D-Bus sleep/wake watcher failed to initialize", "error", err)
		errs = append(errs, fmt.Errorf("logind dbus: %w", err))
	} else {
		w.closers = append(w.closers, closeDBus)
		started++
	}

	if started == 0 {
		cancel()
		close(w.events)
		return nil, errors.Join(errs...)
	}

	go func() {
		<-watchCtx.Done()
		_ = w.Close()
	}()

	return w, nil
}

func (w *linuxLifecycleWatcher) Events() <-chan LifecycleEvent {
	return w.events
}

func (w *linuxLifecycleWatcher) Close() error {
	var closeErr error
	w.closeOnce.Do(func() {
		w.cancel()
		var errs []error
		for _, fn := range w.closers {
			if err := fn(); err != nil {
				errs = append(errs, err)
			}
		}
		w.wg.Wait()
		close(w.events)
		closeErr = errors.Join(errs...)
	})
	return closeErr
}

// startNetlink opens a non-blocking NETLINK_ROUTE socket subscribed to link,
// address, and route multicast groups and blocks on unix.Poll(-1) until an
// event arrives or the wakeup pipe is signaled.
func (w *linuxLifecycleWatcher) startNetlink(ctx context.Context) (func() error, error) {
	nlFD, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("socket(NETLINK_ROUTE): %w", err)
	}

	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_LINK |
			unix.RTMGRP_IPV4_IFADDR |
			unix.RTMGRP_IPV6_IFADDR |
			unix.RTMGRP_IPV4_ROUTE |
			unix.RTMGRP_IPV6_ROUTE,
	}
	if err := unix.Bind(nlFD, sa); err != nil {
		_ = unix.Close(nlFD)
		return nil, fmt.Errorf("bind(NETLINK_ROUTE): %w", err)
	}

	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		_ = unix.Close(nlFD)
		return nil, fmt.Errorf("pipe2: %w", err)
	}
	wakeR, wakeW := pipeFDs[0], pipeFDs[1]

	var stopOnce sync.Once
	stopFn := func() error {
		stopOnce.Do(func() {
			_, _ = unix.Write(wakeW, []byte{1})
		})
		return nil
	}

	pollFn := netlinkPollFn
	recvfromFn := netlinkRecvfromFn

	w.wg.Go(func() {
		defer func() {
			_ = unix.Close(nlFD)
			_ = unix.Close(wakeR)
			_ = unix.Close(wakeW)
		}()

		buf := make([]byte, 64*1024)
		pollFDs := []unix.PollFd{
			{Fd: int32(nlFD), Events: unix.POLLIN},
			{Fd: int32(wakeR), Events: unix.POLLIN},
		}

		for {
			if ctx.Err() != nil {
				return
			}
			pollFDs[0].Revents = 0
			pollFDs[1].Revents = 0

			_, err := pollFn(pollFDs, -1)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}

			if pollFDs[1].Revents != 0 {
				return
			}
			if pollFDs[0].Revents&(unix.POLLHUP|unix.POLLNVAL) != 0 {
				logger.Control().Warn("Linux NETLINK_ROUTE socket hung up or invalid; stopping netlink watcher", "revents", pollFDs[0].Revents)
				return
			}
			if pollFDs[0].Revents&unix.POLLERR != 0 {
				// Drain pending ENOBUFS overflow state; exit cleanly on any
				// other socket error to prevent a unix.Poll busy-spin.
				_, _, rerr := recvfromFn(nlFD, buf, 0)
				if errors.Is(rerr, unix.ENOBUFS) {
					sendLifecycleEvent(w.events, EventNetworkForceReset)
					continue
				}
				logger.Control().Warn("Linux NETLINK_ROUTE socket error; stopping netlink watcher", "revents", pollFDs[0].Revents, "error", rerr)
				return
			}
			if pollFDs[0].Revents&unix.POLLIN == 0 {
				continue
			}

			for {
				n, _, rerr := recvfromFn(nlFD, buf, 0)
				if rerr != nil {
					if errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EWOULDBLOCK) {
						break
					}
					if errors.Is(rerr, unix.ENOBUFS) {
						sendLifecycleEvent(w.events, EventNetworkForceReset)
						break
					}
					if errors.Is(rerr, unix.EINTR) {
						continue
					}
					return
				}
				if n <= 0 {
					break
				}
				if hasRelevantNetlinkEvent(buf[:n]) {
					sendLifecycleEvent(w.events, EventNetworkChange)
				}
			}
		}
	})

	return stopFn, nil
}

func hasRelevantNetlinkEvent(raw []byte) bool {
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return false
	}
	for _, msg := range msgs {
		switch msg.Header.Type {
		case unix.RTM_NEWLINK, unix.RTM_DELLINK,
			unix.RTM_NEWADDR, unix.RTM_DELADDR,
			unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
			return true
		}
	}
	return false
}

// systemDBusAddress resolves the Unix domain socket path for the Linux system
// D-Bus daemon, honoring DBUS_SYSTEM_BUS_ADDRESS when set.
func systemDBusAddress() string {
	addr := strings.TrimSpace(os.Getenv("DBUS_SYSTEM_BUS_ADDRESS"))
	if addr == "" {
		return defaultSystemDBusPath
	}
	for entry := range strings.SplitSeq(addr, ";") {
		entry = strings.TrimSpace(entry)
		rest, ok := strings.CutPrefix(entry, "unix:")
		if !ok {
			continue
		}
		for kv := range strings.SplitSeq(rest, ",") {
			if p, ok := strings.CutPrefix(kv, "path="); ok {
				return p
			}
			if a, ok := strings.CutPrefix(kv, "abstract="); ok {
				return "@" + a
			}
		}
	}
	return defaultSystemDBusPath
}

// startLogindDBus connects to the system D-Bus daemon over a Unix domain socket
// using pure Go, subscribes to org.freedesktop.login1.Manager.PrepareForSleep,
// and emits EventSleep / EventWake signals with zero polling.
func (w *linuxLifecycleWatcher) startLogindDBus(ctx context.Context, socketPath string) (func() error, error) {
	conn, err := net.DialTimeout("unix", socketPath, dbusHandshakeTimeout)
	if err != nil {
		return nil, fmt.Errorf("dial system dbus %q: %w", socketPath, err)
	}

	if err := conn.SetDeadline(time.Now().Add(dbusHandshakeTimeout)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("set dbus handshake deadline: %w", err)
	}

	br := bufio.NewReader(conn)
	if err := dbusAuthExternal(conn, br); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("dbus auth: %w", err)
	}

	// 1. Hello() registers this connection on the bus.
	if err := dbusWriteMethodCall(conn, 1, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", ""); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("dbus Hello write: %w", err)
	}
	if err := dbusWaitReply(br, 1); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("dbus Hello reply: %w", err)
	}

	// 2. AddMatch() subscribes to systemd-logind PrepareForSleep(bool) signals.
	const matchRule = "type='signal',sender='org.freedesktop.login1',interface='org.freedesktop.login1.Manager',member='PrepareForSleep',path='/org/freedesktop/login1'"
	if err := dbusWriteMethodCall(conn, 2, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", matchRule); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("dbus AddMatch write: %w", err)
	}
	if err := dbusWaitReply(br, 2); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("dbus AddMatch reply: %w", err)
	}

	// Clear deadline so steady-state reads block silently with zero wakeups.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clear dbus deadline: %w", err)
	}

	var closeOnce sync.Once
	closeFn := func() error {
		var err error
		closeOnce.Do(func() {
			err = conn.Close()
		})
		return err
	}

	w.wg.Go(func() {
		defer func() { _ = closeFn() }()

		for {
			msg, err := dbusReadMessage(br)
			if err != nil {
				if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
					logger.Control().Debug("logind D-Bus listener stopped", "error", err)
				}
				return
			}
			if ev, ok := parsePrepareForSleepSignal(msg); ok {
				sendLifecycleEvent(w.events, ev)
			}
		}
	})

	return closeFn, nil
}

func dbusAuthExternal(w io.Writer, r *bufio.Reader) error {
	uidHex := hex.EncodeToString([]byte(strconv.Itoa(os.Geteuid())))
	if _, err := fmt.Fprintf(w, "\x00AUTH EXTERNAL %s\r\n", uidHex); err != nil {
		return err
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "OK ") {
		return fmt.Errorf("unexpected auth response: %q", strings.TrimSpace(line))
	}
	_, err = io.WriteString(w, "BEGIN\r\n")
	return err
}

const (
	dbusMsgMethodCall   = 1
	dbusMsgMethodReturn = 2
	dbusMsgError        = 3
	dbusMsgSignal       = 4

	dbusHeaderPath        = 1
	dbusHeaderInterface   = 2
	dbusHeaderMember      = 3
	dbusHeaderReplySerial = 5
	dbusHeaderDestination = 6
	dbusHeaderSignature   = 8
)

type dbusMessage struct {
	order       binary.ByteOrder
	msgType     byte
	serial      uint32
	replySerial uint32
	path        string
	iface       string
	member      string
	signature   string
	body        []byte
}

func dbusWriteMethodCall(w io.Writer, serial uint32, dest, path, iface, member, strArg string) error {
	var body bytes.Buffer
	sig := ""
	if strArg != "" {
		sig = "s"
		_ = binary.Write(&body, binary.LittleEndian, uint32(len(strArg)))
		body.WriteString(strArg)
		body.WriteByte(0)
	}

	var fields bytes.Buffer
	appendDBusHeaderFieldString(&fields, dbusHeaderPath, "o", path)
	appendDBusHeaderFieldString(&fields, dbusHeaderInterface, "s", iface)
	appendDBusHeaderFieldString(&fields, dbusHeaderMember, "s", member)
	appendDBusHeaderFieldString(&fields, dbusHeaderDestination, "s", dest)
	if sig != "" {
		appendDBusHeaderFieldSignature(&fields, dbusHeaderSignature, sig)
	}

	var pkt bytes.Buffer
	pkt.WriteByte('l') // little-endian
	pkt.WriteByte(dbusMsgMethodCall)
	pkt.WriteByte(0) // flags
	pkt.WriteByte(1) // protocol version
	_ = binary.Write(&pkt, binary.LittleEndian, uint32(body.Len()))
	_ = binary.Write(&pkt, binary.LittleEndian, serial)
	_ = binary.Write(&pkt, binary.LittleEndian, uint32(fields.Len()))
	pkt.Write(fields.Bytes())
	padTo8(&pkt)
	pkt.Write(body.Bytes())

	_, err := w.Write(pkt.Bytes())
	return err
}

func appendDBusHeaderFieldString(buf *bytes.Buffer, code byte, variantSig, val string) {
	padTo8(buf)
	buf.WriteByte(code)
	buf.WriteByte(byte(len(variantSig)))
	buf.WriteString(variantSig)
	buf.WriteByte(0)
	padTo4(buf)
	_ = binary.Write(buf, binary.LittleEndian, uint32(len(val)))
	buf.WriteString(val)
	buf.WriteByte(0)
}

func appendDBusHeaderFieldSignature(buf *bytes.Buffer, code byte, sig string) {
	padTo8(buf)
	buf.WriteByte(code)
	buf.WriteByte(1) // variant signature "g"
	buf.WriteByte('g')
	buf.WriteByte(0)
	buf.WriteByte(byte(len(sig)))
	buf.WriteString(sig)
	buf.WriteByte(0)
}

func padTo4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func padTo8(buf *bytes.Buffer) {
	for buf.Len()%8 != 0 {
		buf.WriteByte(0)
	}
}

func dbusWaitReply(r *bufio.Reader, expectedSerial uint32) error {
	for {
		msg, err := dbusReadMessage(r)
		if err != nil {
			return err
		}
		if msg.replySerial != expectedSerial {
			continue
		}
		if msg.msgType == dbusMsgMethodReturn {
			return nil
		}
		if msg.msgType == dbusMsgError {
			return fmt.Errorf("dbus error reply for serial %d", expectedSerial)
		}
	}
}

func dbusReadMessage(r *bufio.Reader) (*dbusMessage, error) {
	var fixed [16]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return nil, err
	}

	var order binary.ByteOrder
	switch fixed[0] {
	case 'l':
		order = binary.LittleEndian
	case 'B':
		order = binary.BigEndian
	default:
		return nil, fmt.Errorf("invalid dbus endianness %q", fixed[0])
	}

	bodyLen := order.Uint32(fixed[4:8])
	serial := order.Uint32(fixed[8:12])
	fieldsLen := order.Uint32(fixed[12:16])

	if fieldsLen > maxDBusMessageSize || bodyLen > maxDBusMessageSize {
		return nil, fmt.Errorf("dbus message exceeds size limit (fields=%d body=%d)", fieldsLen, bodyLen)
	}

	paddedFieldsLen := (fieldsLen + 7) &^ 7
	rest := make([]byte, paddedFieldsLen+bodyLen)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}

	msg := &dbusMessage{
		order:   order,
		msgType: fixed[1],
		serial:  serial,
		body:    rest[paddedFieldsLen:],
	}
	parseDBusHeaderFields(msg, rest[:fieldsLen])
	return msg, nil
}

func parseDBusHeaderFields(msg *dbusMessage, data []byte) {
	pos := 0
	for pos < len(data) {
		// Each header field struct (yv) is aligned to 8 bytes.
		pos = (pos + 7) &^ 7
		if pos+2 > len(data) {
			return
		}
		code := data[pos]
		sigLen := int(data[pos+1])
		pos += 2
		if pos+sigLen+1 > len(data) {
			return
		}
		vsig := string(data[pos : pos+sigLen])
		pos += sigLen + 1 // skip trailing NUL

		switch vsig {
		case "s", "o":
			pos = (pos + 3) &^ 3
			if pos+4 > len(data) {
				return
			}
			slen := int(msg.order.Uint32(data[pos : pos+4]))
			pos += 4
			if pos+slen+1 > len(data) {
				return
			}
			val := string(data[pos : pos+slen])
			pos += slen + 1
			switch code {
			case dbusHeaderPath:
				msg.path = val
			case dbusHeaderInterface:
				msg.iface = val
			case dbusHeaderMember:
				msg.member = val
			}
		case "g":
			if pos+1 > len(data) {
				return
			}
			glen := int(data[pos])
			pos++
			if pos+glen+1 > len(data) {
				return
			}
			if code == dbusHeaderSignature {
				msg.signature = string(data[pos : pos+glen])
			}
			pos += glen + 1
		case "u":
			pos = (pos + 3) &^ 3
			if pos+4 > len(data) {
				return
			}
			val := msg.order.Uint32(data[pos : pos+4])
			pos += 4
			if code == dbusHeaderReplySerial {
				msg.replySerial = val
			}
		default:
			// Unknown variant type in header fields; stop parsing remaining fields safely.
			return
		}
	}
}

func parsePrepareForSleepSignal(msg *dbusMessage) (LifecycleEvent, bool) {
	if msg == nil || msg.msgType != dbusMsgSignal {
		return 0, false
	}
	if msg.path != "/org/freedesktop/login1" || msg.iface != "org.freedesktop.login1.Manager" || msg.member != "PrepareForSleep" {
		return 0, false
	}
	if msg.signature != "" && msg.signature != "b" {
		return 0, false
	}
	if len(msg.body) < 4 {
		return 0, false
	}
	if msg.order.Uint32(msg.body[:4]) != 0 {
		return EventSleep, true
	}
	return EventWake, true
}
