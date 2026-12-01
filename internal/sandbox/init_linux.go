//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

// Paths inside the sandbox.
const (
	ProxySock  = "/run/vetkit/proxy.sock"
	EventsSock = "/run/vetkit/events.sock"
)

// Init is `vetkit __sandbox-init`, the first process inside the sandbox
// (SPEC §6.7). It bridges the proxy, logs DNS, drops capabilities and runs
// the target, exiting with its status.
func Init(args []string) int {
	ctx := context.Background()
	lc := &net.ListenConfig{}
	if len(args) > 0 && args[0] == "--dns-probe" {
		c, err := lc.ListenPacket(ctx, "udp", "127.0.0.1:53")
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "vetkit init: dns probe:", err)
			return 4
		}
		_ = c.Close()
		return 0
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		_, _ = fmt.Fprintln(os.Stderr, "vetkit init: no command")
		return 2
	}

	// The target is started from this locked thread, so it inherits the
	// credentials this thread drops even when the drop can't reach every
	// thread.
	runtime.LockOSThread()

	dialer := &net.Dialer{}
	events, _ := dialer.DialContext(ctx, "unixgram", EventsSock)
	send := func(v any) {
		if events == nil {
			return
		}
		b, _ := json.Marshal(v)
		_, _ = events.Write(b)
	}

	if ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:3128"); err == nil {
		go bridge(ctx, ln)
	}
	if pc, err := lc.ListenPacket(ctx, "udp", "127.0.0.1:53"); err == nil {
		go dnsLogger(pc, send)
	} else {
		send(map[string]string{"type": "dns-unavailable"})
	}

	if err := dropCaps(); err != nil {
		send(map[string]string{"type": "caps-kept", "error": err.Error()})
	}

	cmd := exec.CommandContext(ctx, args[0], args[1:]...) //nolint:gosec // running the target inside the sandbox is the point
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "vetkit init:", err)
		return 127
	}
	go func() {
		for s := range sigs {
			_ = cmd.Process.Signal(s)
		}
	}()
	err := cmd.Wait()
	if events != nil {
		_ = events.Close()
	}
	if cmd.ProcessState != nil {
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return cmd.ProcessState.ExitCode()
	}
	if err != nil {
		return 1
	}
	return 0
}

// dropCaps clears the effective, permitted and inheritable capability sets
// and sets no_new_privs, on every thread when the runtime allows it, and on
// the current (locked) thread otherwise.
func dropCaps() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	_, _, e1 := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0) //nolint:gosec // capset needs raw pointers
	_, _, e2 := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0)
	if e1 == 0 && e2 == 0 {
		return nil
	}
	if !errors.Is(e1, syscall.ENOTSUP) && e1 != 0 {
		return fmt.Errorf("capset on all threads: %w", e1)
	}
	// cgo is linked in, so AllThreadsSyscall is unavailable: drop on this
	// locked thread, which starts the target.
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capset: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl no_new_privs: %w", err)
	}
	return nil
}

// bridge forwards each TCP connection on 127.0.0.1:3128 to the host proxy.
func bridge(ctx context.Context, ln net.Listener) {
	dialer := &net.Dialer{}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = c.Close() }()
			u, err := dialer.DialContext(ctx, "unix", ProxySock)
			if err != nil {
				return
			}
			defer func() { _ = u.Close() }()
			go func() { _, _ = io.Copy(u, c) }()
			_, _ = io.Copy(c, u)
		}()
	}
}

// dnsLogger reports every query to the host and answers NXDOMAIN.
func dnsLogger(pc net.PacketConn, send func(any)) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		qs, err := p.AllQuestions()
		if err != nil {
			continue
		}
		for _, q := range qs {
			send(map[string]string{"type": "dns", "name": q.Name.String(), "qtype": typeName(q.Type)})
		}
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, RecursionDesired: h.RecursionDesired, RCode: dnsmessage.RCodeNameError},
			Questions: qs,
		}
		out, err := resp.Pack()
		if err != nil {
			continue
		}
		_, _ = pc.WriteTo(out, addr)
	}
}

func typeName(t dnsmessage.Type) string {
	s := t.String()
	if len(s) > 4 && s[:4] == "Type" {
		return s[4:]
	}
	return s
}
