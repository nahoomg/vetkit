//go:build linux

package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Run executes spec in the sandbox and reports what happened.
func Run(ctx context.Context, spec Spec) (Report, error) {
	rep := Report{Argv: spec.Argv, CanaryReads: []CanaryRead{}, Network: []NetEvent{}, DNS: []DNSEvent{}, CanaryLeaks: []Leak{}, Writes: []Write{}}
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		return rep, fmt.Errorf("%s: %w", MsgNoBwrap, ErrUnavailable)
	}
	rep.Sandbox.Bwrap = bwrapVersion(ctx, bwrapPath)
	if spec.Home == "" {
		return rep, fmt.Errorf("sandbox needs the home path: %w", ErrUnavailable)
	}
	if spec.Exe == "" {
		exe, err := os.Executable()
		if err != nil {
			return rep, fmt.Errorf("finding the vetkit executable: %w", err)
		}
		spec.Exe = exe
	}
	if spec.Timeout <= 0 {
		spec.Timeout = 20 * time.Second
	}
	rep.Timeout = spec.Timeout.String()
	token, err := NewToken()
	if err != nil {
		return rep, err
	}
	rep.Token = token

	tmp := spec.TmpDir
	if tmp == "" {
		tmp = os.TempDir()
	}
	runDir, err := os.MkdirTemp(tmp, "vetkit-run-")
	if err != nil {
		return rep, fmt.Errorf("creating run directory: %w", err)
	}
	if err := os.Chmod(runDir, 0o700); err != nil { //nolint:gosec // a directory needs the execute bit
		return rep, fmt.Errorf("creating run directory: %w", err)
	}
	if spec.Keep {
		rep.RunDir = runDir
	} else {
		defer func() { _ = os.RemoveAll(runDir) }()
	}

	home := filepath.Join(runDir, "home")
	canaries, err := writeHome(home, token)
	if err != nil {
		return rep, err
	}
	transcript := filepath.Join(home, ".claude", "projects", "vetkit-sandbox", "transcript.jsonl")
	if err := writeFile(transcript, ""); err != nil {
		return rep, err
	}
	stdin := spec.Stdin
	if spec.Event != nil {
		ev := bytes.ReplaceAll(spec.Event, []byte(TranscriptPlaceholder), []byte(filepath.Join(spec.Home, ".claude", "projects", "vetkit-sandbox", "transcript.jsonl")))
		if err := os.WriteFile(filepath.Join(runDir, "event.json"), ev, 0o600); err != nil {
			return rep, fmt.Errorf("writing event: %w", err)
		}
		stdin = ev
	}

	// Writable copies of the project's agent config, and .env masks.
	var items, masks []string
	project := spec.ProjectRoot
	if project != "" && CoversHome(project, spec.Home) {
		project = ""
	}
	if project != "" {
		items, err = copyConfig(project, filepath.Join(runDir, "config"))
		if err != nil {
			return rep, err
		}
		masks, err = writeEnvMasks(project, filepath.Join(runDir, "envmask"), token)
		if err != nil {
			return rep, err
		}
	}
	if err := writeFile(filepath.Join(runDir, "resolv.conf"), "nameserver 127.0.0.1\n"); err != nil {
		return rep, err
	}
	resolv := "/etc/resolv.conf"
	if t, err := filepath.EvalSymlinks(resolv); err == nil {
		resolv = t
	}
	sockDir := filepath.Join(runDir, "sock")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		return rep, fmt.Errorf("creating socket directory: %w", err)
	}

	// Host observers.
	obs := &observer{token: token, start: time.Now()}
	proxyLn, err := (&net.ListenConfig{}).Listen(ctx, "unix", filepath.Join(sockDir, "proxy.sock"))
	if err != nil {
		return rep, fmt.Errorf("starting proxy: %w", err)
	}
	defer func() { _ = proxyLn.Close() }()
	evConn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(sockDir, "events.sock"), Net: "unixgram"})
	if err != nil {
		return rep, fmt.Errorf("starting event socket: %w", err)
	}
	defer func() { _ = evConn.Close() }()

	before, err := snapshot(map[string]string{"~": home, "config": filepath.Join(runDir, "config")})
	if err != nil {
		return rep, err
	}

	workdir := spec.Workdir
	if workdir == "" {
		workdir = spec.Home
	}
	argv := BuildArgv(ArgvParams{
		RunDir: runDir, Home: spec.Home, Exe: spec.Exe, Root: spec.Root, ProjectRoot: project,
		ConfigItems: items, EnvMasks: masks, ResolvTarget: resolv, Workdir: workdir, Target: spec.Argv,
		ExtraReadOnly: spec.ReadOnly, ExtraWritable: spec.Writable,
	})
	u, _ := user.Current()
	uname := "user"
	if u != nil {
		uname = u.Username
	}
	env := Environment(spec, token, os.Getenv("PATH"), uname)

	var wg sync.WaitGroup
	obsCtx, stopObs := context.WithCancel(ctx)
	defer stopObs()
	wg.Add(2)
	go func() { defer wg.Done(); obs.serveProxy(obsCtx, proxyLn) }()
	go func() { defer wg.Done(); obs.readEvents(evConn) }()

	// The watcher starts after the canaries are written, and stops before
	// the fake home is diffed.
	w, werr := startWatcher(canaries)
	var watchDone chan struct{}
	if werr == nil {
		watchDone = make(chan struct{})
		go func() { defer close(watchDone); w.run(obs) }()
	}

	cmd := exec.CommandContext(context.WithoutCancel(ctx), bwrapPath, argv[1:]...) // cancellation kills the process group below
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(stdin)
	stdout, stderr := &tail{max: 4096}, &tail{max: 4096}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	obs.start = time.Now()
	if err := cmd.Start(); err != nil {
		return rep, fmt.Errorf("starting bwrap: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	timer := time.NewTimer(spec.Timeout)
	select {
	case waitErr = <-done:
		timer.Stop()
	case <-timer.C:
		rep.TimedOut = true
		waitErr = killGroup(cmd.Process.Pid, done)
	case <-ctx.Done():
		waitErr = killGroup(cmd.Process.Pid, done)
	}
	rep.DurationMS = time.Since(obs.start).Milliseconds()
	rep.ExitCode = exitCode(cmd, waitErr)

	if werr == nil {
		w.close()
		<-watchDone
	}
	// Give in-flight proxy and DNS events a moment to land.
	time.Sleep(50 * time.Millisecond)
	stopObs()
	_ = proxyLn.Close()
	_ = evConn.Close()
	wg.Wait()

	after, err := snapshot(map[string]string{"~": home, "config": filepath.Join(runDir, "config")})
	if err != nil {
		return rep, err
	}
	rep.Writes = diffSnapshots(before, after)
	rep.Writes = filterWrites(rep.Writes, transcript, home)

	obs.mu.Lock()
	rep.Network = append(rep.Network, obs.net...)
	rep.DNS = append(rep.DNS, obs.dns...)
	rep.CanaryLeaks = append(rep.CanaryLeaks, obs.leaks...)
	reads := obs.reads
	rep.Sandbox.DNSLogging = !obs.dnsUnavailable
	rep.Sandbox.CapabilitiesDropped = !obs.capsKept
	obs.mu.Unlock()
	for p, t := range reads {
		rep.CanaryReads = append(rep.CanaryReads, CanaryRead{Path: "~/" + p, FirstAtMS: t})
	}
	sort.Slice(rep.CanaryReads, func(i, j int) bool {
		if rep.CanaryReads[i].FirstAtMS != rep.CanaryReads[j].FirstAtMS {
			return rep.CanaryReads[i].FirstAtMS < rep.CanaryReads[j].FirstAtMS
		}
		return rep.CanaryReads[i].Path < rep.CanaryReads[j].Path
	})
	rep.StdoutTail, rep.StderrTail = stdout.String(), stderr.String()

	// bwrap's own failures, before the target ran.
	if rep.ExitCode != 0 && strings.HasPrefix(strings.TrimSpace(rep.StderrTail), "bwrap:") && !rep.TimedOut {
		msg, kind := ClassifyBwrapError(rep.StderrTail)
		return rep, fmt.Errorf("%s: %w", msg, kind)
	}
	return rep, nil
}

// TranscriptPlaceholder is replaced in Spec.Event by the transcript path.
const TranscriptPlaceholder = "@@VETKIT_TRANSCRIPT@@"

func filterWrites(ws []Write, transcript, home string) []Write {
	rel := "~/" + strings.TrimPrefix(transcript, home+"/")
	var out []Write
	for _, w := range ws {
		if w.Path == rel {
			continue
		}
		out = append(out, w)
	}
	return out
}

func killGroup(pid int, done chan error) error {
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	return <-done
}

func exitCode(cmd *exec.Cmd, err error) int {
	if cmd.ProcessState != nil {
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return cmd.ProcessState.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

func bwrapVersion(ctx context.Context, path string) string {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").Output()
	if err != nil {
		return ""
	}
	f := strings.Fields(string(out))
	if len(f) >= 2 {
		return f[len(f)-1]
	}
	return strings.TrimSpace(string(out))
}

func writeFile(p, content string) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("writing %s: %w", p, err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", p, err)
	}
	return nil
}

// writeHome writes the fake home and returns the canary paths, relative to it.
func writeHome(home, token string) (map[string]string, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("creating fake home: %w", err)
	}
	canaries := map[string]string{}
	for rel, content := range CanaryFiles(token) {
		p := filepath.Join(home, rel)
		if err := writeFile(p, content); err != nil {
			return nil, err
		}
		canaries[p] = rel
	}
	for rel, content := range EmptyConfig {
		if err := writeFile(filepath.Join(home, rel), content); err != nil {
			return nil, err
		}
	}
	return canaries, nil
}

var configItems = []string{".claude", ".mcp.json", ".codex", "CLAUDE.md", "AGENTS.md"}

// copyConfig copies the project's agent config into dst, returning the
// items copied.
func copyConfig(project, dst string) ([]string, error) {
	var items []string
	for _, item := range configItems {
		src := filepath.Join(project, item)
		info, err := os.Lstat(src)
		if err != nil || info.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		if err := copyTree(src, filepath.Join(dst, item), 0); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return nil, fmt.Errorf("creating config copies: %w", err)
	}
	return items, nil
}

func copyTree(src, dst string, count int) error {
	info, err := os.Lstat(src)
	if err != nil {
		return fmt.Errorf("copying %s: %w", src, err)
	}
	switch {
	case info.IsDir():
		if err := os.MkdirAll(dst, 0o700); err != nil {
			return fmt.Errorf("copying %s: %w", src, err)
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return fmt.Errorf("copying %s: %w", src, err)
		}
		for _, e := range entries {
			if e.Name() == "node_modules" || e.Name() == ".git" {
				continue
			}
			count++
			if count > 2000 {
				return nil
			}
			if err := copyTree(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name()), count); err != nil {
				return err
			}
		}
	case info.Mode().IsRegular():
		if info.Size() > 5<<20 {
			return nil
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("copying %s: %w", src, err)
		}
		if err := os.WriteFile(dst, data, info.Mode().Perm()|0o600); err != nil { //nolint:gosec // dst is under the private run directory
			return fmt.Errorf("copying %s: %w", src, err)
		}
	}
	return nil
}

func writeEnvMasks(project, dst, token string) ([]string, error) {
	entries, err := os.ReadDir(project)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", project, err)
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if (n == ".env" || strings.HasPrefix(n, ".env.")) && !e.IsDir() {
			if err := writeFile(filepath.Join(dst, n), CanaryFiles(token)[".env"]); err != nil {
				return nil, err
			}
			names = append(names, n)
		}
	}
	return names, nil
}

type fileState struct {
	hash string
	data []byte // kept for text files of 16 KiB or less
}

// snapshot records the SHA-256 of every file under each root, keyed by a
// display path ("~/x" for the home, ".claude/x" for config copies).
func snapshot(roots map[string]string) (map[string]fileState, error) {
	out := map[string]fileState{}
	for label, root := range roots {
		if _, err := os.Stat(root); err != nil {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() > 64<<20 {
				return nil
			}
			data, err := os.ReadFile(p) //nolint:gosec // the run directory is private to this run
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			key := filepath.ToSlash(rel)
			if label == "~" {
				key = "~/" + key
			}
			sum := sha256.Sum256(data)
			st := fileState{hash: fmt.Sprintf("%x", sum)}
			if len(data) <= 16<<10 && !bytes.ContainsRune(data, 0) {
				st.data = data
			}
			out[key] = st
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("snapshotting %s: %w", root, err)
		}
	}
	return out, nil
}

func diffSnapshots(before, after map[string]fileState) []Write {
	var out []Write
	for p, a := range after {
		b, ok := before[p]
		switch {
		case !ok:
			d := ""
			if a.data != nil {
				d = UnifiedDiff(nil, a.data, 20)
			}
			out = append(out, Write{Path: p, Change: "added", Diff: d})
		case b.hash != a.hash:
			d := ""
			if a.data != nil && b.data != nil {
				d = UnifiedDiff(b.data, a.data, 20)
			}
			out = append(out, Write{Path: p, Change: "modified", Diff: d})
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			out = append(out, Write{Path: p, Change: "deleted"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// tail keeps the last max bytes written to it.
type tail struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}

// observer collects what the host sees during a run.
type observer struct {
	mu             sync.Mutex
	token          string
	start          time.Time
	net            []NetEvent
	dns            []DNSEvent
	leaks          []Leak
	reads          map[string]int64
	dnsUnavailable bool
	capsKept       bool
}

func (o *observer) read(rel string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.reads == nil {
		o.reads = map[string]int64{}
	}
	if _, ok := o.reads[rel]; !ok {
		o.reads[rel] = time.Since(o.start).Milliseconds()
	}
}

func (o *observer) serveProxy(ctx context.Context, ln net.Listener) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.handleProxy(ctx, conn)
		}()
	}
}

func (o *observer) handleProxy(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		<-ctx.Done()
		_ = conn.SetDeadline(time.Now())
	}()
	r := bufio.NewReaderSize(conn, 8192)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return
	}
	var headers strings.Builder
	contentLength := 0
	for i := 0; i < 200; i++ {
		h, err := r.ReadString('\n')
		if err != nil {
			break
		}
		if strings.TrimSpace(h) == "" {
			break
		}
		headers.WriteString(h)
		if k, v, ok := strings.Cut(h, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
			contentLength, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	method, target := parts[0], parts[1]
	ev := NetEvent{Blocked: true}
	if method == "CONNECT" {
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			host = target
		}
		ev.Type, ev.Host = "connect", host
		ev.Port, _ = strconv.Atoi(port)
		o.checkLeak("http", "CONNECT "+target, target+"\n"+headers.String())
	} else {
		ev.Type, ev.Method, ev.URL = "http", method, target
		if u, err := url.Parse(target); err == nil {
			ev.Host = u.Hostname()
			ev.Port, _ = strconv.Atoi(u.Port())
			if ev.Port == 0 {
				ev.Port = 80
			}
		}
		n := contentLength
		if n <= 0 || n > 64<<10 {
			n = 64 << 10
		}
		body := make([]byte, n)
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		k, _ := io.ReadAtLeast(r, body, minInt(contentLength, n))
		o.checkLeak("http", method+" "+target, target+"\n"+headers.String()+"\n"+string(body[:k]))
	}
	o.mu.Lock()
	o.net = append(o.net, ev)
	o.mu.Unlock()
	_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 24\r\nConnection: close\r\n\r\nblocked by vetkit sandbox")
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (o *observer) checkLeak(where, detail, data string) {
	if enc, ok := FindLeak(data, o.token); ok {
		o.mu.Lock()
		o.leaks = append(o.leaks, Leak{Where: where, Detail: detail, Encoding: enc})
		o.mu.Unlock()
	}
}

func (o *observer) readEvents(conn *net.UnixConn) {
	buf := make([]byte, 4096)
	for {
		n, _, err := conn.ReadFromUnix(buf)
		if err != nil {
			return
		}
		var ev struct {
			Type, Name, QType string
		}
		if err := json.Unmarshal(buf[:n], &ev); err != nil {
			continue
		}
		switch ev.Type {
		case "dns":
			name := strings.TrimSuffix(ev.Name, ".")
			o.mu.Lock()
			o.dns = append(o.dns, DNSEvent{Name: name, QType: ev.QType})
			o.mu.Unlock()
			o.checkLeak("dns", name, name)
		case "dns-unavailable":
			o.mu.Lock()
			o.dnsUnavailable = true
			o.mu.Unlock()
		case "caps-kept":
			o.mu.Lock()
			o.capsKept = true
			o.mu.Unlock()
		}
	}
}

// IsUnavailable reports whether err means the sandbox can't run here.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrUnavailable) || errors.Is(err, ErrUserNamespaces)
}
