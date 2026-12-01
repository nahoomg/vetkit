//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Doctor checks whether the sandbox can run here (SPEC §6.2).
func Doctor(ctx context.Context) (Status, error) {
	return doctor(ctx, "")
}

// DoctorWith runs doctor with an explicit vetkit executable for the DNS probe.
func DoctorWith(ctx context.Context, exe string) (Status, error) { return doctor(ctx, exe) }

func doctor(ctx context.Context, exe string) (Status, error) {
	st := Status{Platform: runtime.GOOS + "/" + runtime.GOARCH}
	path, err := exec.LookPath("bwrap")
	if err != nil {
		st.Message = MsgNoBwrap
		return st, fmt.Errorf("bwrap not found: %w", ErrUnavailable)
	}
	st.Bwrap = bwrapVersion(ctx, path)
	if !versionAtLeast(st.Bwrap, 0, 5) {
		st.Message = fmt.Sprintf("bubblewrap %s is too old; vetkit needs 0.5 or later.", st.Bwrap)
		return st, fmt.Errorf("bwrap %s: %w", st.Bwrap, ErrUnavailable)
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	probe := exec.CommandContext(pctx, path, "--unshare-all", "--uid", "0", "--gid", "0", "--cap-add", "CAP_NET_BIND_SERVICE", "--ro-bind", "/", "/", "--", "/bin/true")
	probe.Stderr = &stderr
	if err := probe.Run(); err != nil {
		st.BwrapStderr = stderr.String()
		msg, kind := ClassifyBwrapError(st.BwrapStderr)
		st.Message = msg
		return st, fmt.Errorf("bwrap probe: %w", kind)
	}
	st.Namespaces = true
	st.Ready = true
	if exe == "" {
		exe, _ = os.Executable()
	}
	if exe != "" {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		dns := exec.CommandContext(dctx, path, "--unshare-all", "--die-with-parent", "--uid", "0", "--gid", "0", "--cap-add", "CAP_NET_BIND_SERVICE",
			"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/run", "--ro-bind", exe, "/run/vetkit-bin",
			"--", "/run/vetkit-bin", "__sandbox-init", "--dns-probe")
		st.DNS = dns.Run() == nil
	}
	return st, nil
}

func versionAtLeast(v string, major, minor int) bool {
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return ma > major || (ma == major && mi >= minor)
}
