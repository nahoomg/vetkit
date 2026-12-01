package shell

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/nahoomg/vetkit/internal/model"
)

// nonReading commands take paths without reading the file contents.
var nonReading = map[string]bool{
	"echo": true, "printf": true, "mkdir": true, "touch": true, "rm": true, "rmdir": true, "chmod": true, "chown": true,
	"ls": true, "test": true, "[": true, "[[": true, "cd": true, "export": true, "unset": true, "local": true, "declare": true,
	"readonly": true, "basename": true, "dirname": true, "realpath": true, "stat": true, "mkfifo": true, "which": true, "type": true,
}

var copyLike = map[string]bool{"cp": true, "mv": true, "install": true, "ln": true, "rsync": true}

func (s *scan) call(x *syntax.CallExpr) {
	c := newCmd(x)
	name := c.name()
	if name == "" {
		if len(c.argv) > 0 && c.lit[0] && path.Base(c.argv[0]) == "env" && c.unwrap() == len(c.argv) {
			s.add("VK203", x, "Dumps the whole environment with env", "the environment")
		}
		return
	}
	args := c.args()
	words := c.argWords()

	// Inline code and nested shell.
	if inner, lang, w := inlineArg(name, args, words); inner != "" || w != nil {
		switch {
		case lang == "sh" && w != nil:
			s.nestedShell(name, w)
		case lang != "" && s.a.Inline != nil && w != nil:
			if src, ok := rawLit(w); ok {
				where := s.at(w, "").Location
				s.out = append(s.out, s.a.Inline(s.ctx, lang, src, where, s.instructed)...)
			} else {
				f := model.NewFinding("VK306", s.instructed)
				f.Detail = name + " runs code built at runtime"
				f.Evidence = []model.Evidence{s.at(x, "")}
				s.out = append(s.out, f)
			}
		}
	}
	if name == "eval" {
		s.substRun(x, words, "eval")
		if len(words) > 0 && s.depth < 3 {
			all := true
			var parts []string
			for _, w := range words {
				t, ok := rawLit(w)
				all = all && ok
				parts = append(parts, t)
			}
			if all {
				s.recurse(strings.Join(parts, " "), words[0])
			}
		}
	}
	if isInterpreter(name) || name == "source" || name == "." {
		s.substRun(x, words, name)
	}

	// Network.
	if !s.consumed[x] {
		if hosts, ok := networkUse(name, args, c.lit[c.unwrap()+1:]); ok {
			s.add("VK204", x, networkDetail(name, hosts), hosts...)
		}
	}

	// Credential reads.
	if !nonReading[name] {
		var read []string
		for i, a := range args {
			if copyLike[name] && i == len(args)-1 {
				break
			}
			if isCredentialPath(a) {
				read = append(read, cleanPath(a))
			}
		}
		if read = uniq(read); len(read) > 0 {
			s.add("VK203", x, "Reads "+JoinAnd(read), read...)
		}
	}
	if cc := credentialCommand(name, args); cc != "" {
		s.add("VK203", x, "Runs "+cc, cc)
	}
	if name == "printenv" && len(args) == 0 {
		s.add("VK203", x, "Dumps the whole environment with printenv", "the environment")
	}
	if name == "printenv" {
		for _, a := range args {
			if secretEnvRe.MatchString(a) {
				s.add("VK203", x, "Reads the secret environment variable "+a, "$"+a)
			}
		}
	}
	if name == "export" && len(args) == 1 && args[0] == "-p" {
		s.add("VK203", x, "Dumps the whole environment with export -p", "the environment")
	}

	// Writes through commands.
	switch {
	case name == "tee":
		verb := "writes to"
		for _, a := range args {
			if a == "-a" || a == "--append" {
				verb = "appends to"
			}
		}
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				s.write(a, x, verb)
			}
		}
	case copyLike[name] && len(args) >= 2:
		s.write(args[len(args)-1], x, "copies a file to")
	case name == "sed" && len(args) > 0:
		for _, a := range args {
			if strings.HasPrefix(a, "-i") {
				s.write(args[len(args)-1], x, "edits")
				break
			}
		}
	}

	// Persistence commands.
	if p := persistenceCommand(name, args); p != "" {
		f := s.add("VK206", x, "Runs "+p)
		f.Title += ": runs " + p
	}

	// Privilege.
	if p := privilege(c); p != "" {
		s.add("VK208", x, "Uses "+p)
	}

	// Destructive.
	if d := destructive(name, args); d != "" {
		s.add("VK209", x, d)
	}

	// Download, chmod +x and run tracking (VK201 across commands).
	s.track(c, x)

	// Large base64 payloads that aren't run.
	if !s.consumed[x] {
		for _, w := range words {
			t, ok := rawLit(w)
			if !ok || len(t) < 1024 {
				continue
			}
			for _, m := range b64Re.FindAllString(t, -1) {
				if len(m) < 1024 {
					continue
				}
				{
					f := s.add("VK202", w, "Contains a "+sizeKiB(len(m))+" base64 payload that isn't run here")
					f.Severity = model.Medium
					f.Title = "Large base64 payload"
					break
				}
			}
		}
	}
}

func sizeKiB(n int) string {
	k := n / 1024
	if k < 1 {
		k = 1
	}
	return itoa(k) + " KiB"
}

func itoa(i int) string { return strconv.Itoa(i) }

// inlineArg finds python -c, node -e and sh -c arguments.
func inlineArg(name string, args []string, words []*syntax.Word) (string, string, *syntax.Word) {
	lang := ""
	flag := ""
	switch {
	case strings.HasPrefix(name, "python"):
		lang, flag = "python", "-c"
	case name == "node" || name == "nodejs" || name == "bun" || name == "deno":
		lang, flag = "js", "-e"
	case name == "sh" || name == "bash" || name == "zsh" || name == "dash" || name == "ksh":
		lang, flag = "sh", "-c"
	default:
		return "", "", nil
	}
	for i, a := range args {
		isFlag := a == flag || (lang == "js" && (a == "--eval" || a == "-p" || a == "--print"))
		if lang == "sh" && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "c") {
			isFlag = true
		}
		if isFlag && i+1 < len(args) && i+1 < len(words) {
			return args[i+1], lang, words[i+1]
		}
	}
	return "", "", nil
}

func (s *scan) nestedShell(name string, w *syntax.Word) {
	if src, ok := rawLit(w); ok {
		s.recurse(src, w)
	}
	_ = name
}

func (s *scan) recurse(src string, at syntax.Node) {
	if s.depth >= 3 {
		return
	}
	where := s.at(at, "").Location
	s.out = append(s.out, s.a.source(s.ctx, src, where, s.instructed, s.st, s.depth+1)...)
}

// substRun detects interpreters and eval fed by a download or a decode in a
// command or process substitution.
func (s *scan) substRun(x *syntax.CallExpr, words []*syntax.Word, runner string) {
	for _, w := range words {
		for _, part := range allParts(w) {
			var stmts []*syntax.Stmt
			proc := false
			switch p := part.(type) {
			case *syntax.CmdSubst:
				stmts = p.Stmts
			case *syntax.ProcSubst:
				stmts, proc = p.Stmts, true
			default:
				continue
			}
			if proc && runner == "eval" {
				continue
			}
			fetchCall, decodeCall := false, false
			for _, st := range stmts {
				syntax.Walk(st, func(n syntax.Node) bool {
					if c, ok := n.(*syntax.CallExpr); ok && len(c.Args) > 0 {
						cc := newCmd(c)
						if fetchTools[cc.name()] {
							fetchCall = true
						}
						if isDecoder(cc) {
							decodeCall = true
						}
					}
					return true
				})
			}
			switch {
			case decodeCall:
				var payload string
				for _, st := range stmts {
					if p, ok := findPayload(st); ok {
						payload = p
						break
					}
				}
				for _, st := range stmts {
					s.consume(st)
				}
				s.decodedFinding(payload, runner, x)
				return
			case fetchCall:
				var hosts []string
				for _, st := range stmts {
					hosts = append(hosts, s.stageHosts(st)...)
					s.consume(st)
				}
				hosts = uniq(hosts)
				what := "a download"
				if len(hosts) > 0 {
					what += " from " + strings.Join(hosts, ", ")
				}
				s.add("VK201", x, "Runs "+what+" with "+runner, hosts...)
				return
			}
		}
	}
}

func allParts(w *syntax.Word) []syntax.WordPart {
	var out []syntax.WordPart
	for _, p := range w.Parts {
		out = append(out, p)
		if dq, ok := p.(*syntax.DblQuoted); ok {
			out = append(out, dq.Parts...)
		}
	}
	return out
}

func networkUse(name string, args []string, lit []bool) ([]string, bool) {
	var hosts []string
	for _, a := range args {
		hosts = append(hosts, hostsIn(a)...)
	}
	switch {
	case networkTools[name]:
		if len(hosts) == 0 && (name == "ssh" || name == "scp" || name == "sftp") {
			for _, a := range args {
				if h := sshHost(a); h != "" {
					hosts = append(hosts, h)
				}
			}
		}
		return uniq(hosts), true
	case name == "rsync":
		for _, a := range args {
			if strings.HasPrefix(a, "rsync://") || sshHost(a) != "" {
				return uniq(hosts), true
			}
		}
	case name == "openssl":
		if len(args) > 0 && args[0] == "s_client" {
			return uniq(hosts), true
		}
	case name == "dig" || name == "nslookup" || name == "host":
		for i := range args {
			if i < len(lit) && !lit[i] {
				return uniq(hosts), true
			}
		}
	}
	return nil, false
}

var sshHostRe = regexp.MustCompile(`^(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}|[A-Za-z0-9-]+):`)

func sshHost(a string) string {
	if strings.HasPrefix(a, "/") || strings.HasPrefix(a, ".") || strings.HasPrefix(a, "-") {
		return ""
	}
	if m := sshHostRe.FindStringSubmatch(a); m != nil {
		return strings.ToLower(m[1])
	}
	if i := strings.IndexByte(a, '@'); i > 0 && !strings.ContainsAny(a, "/:") {
		return strings.ToLower(a[i+1:])
	}
	return ""
}

func networkDetail(name string, hosts []string) string {
	if len(hosts) > 0 {
		return "Uses " + name + " to reach " + strings.Join(hosts, ", ")
	}
	return "Uses " + name
}

func credentialCommand(name string, args []string) string {
	j := strings.Join(args, " ")
	switch name {
	case "security":
		for _, sub := range []string{"find-generic-password", "find-internet-password", "dump-keychain"} {
			if len(args) > 0 && args[0] == sub {
				return "security " + sub
			}
		}
	case "secret-tool":
		if len(args) > 0 && args[0] == "lookup" {
			return "secret-tool lookup"
		}
	case "gh":
		if strings.HasPrefix(j, "auth token") {
			return "gh auth token"
		}
	case "aws":
		if strings.HasPrefix(j, "configure export-credentials") {
			return "aws configure export-credentials"
		}
	}
	return ""
}

func persistenceCommand(name string, args []string) string {
	switch name {
	case "crontab":
		for _, a := range args {
			if a == "-l" || a == "-r" {
				return ""
			}
		}
		return "crontab"
	case "systemctl":
		user, act := false, ""
		for _, a := range args {
			if a == "--user" {
				user = true
			}
			if a == "enable" || a == "start" {
				act = a
			}
		}
		if user && act != "" {
			return "systemctl --user " + act
		}
	case "launchctl":
		if len(args) > 0 && (args[0] == "load" || args[0] == "bootstrap") {
			return "launchctl " + args[0]
		}
	case "at":
		return "at"
	}
	return ""
}

var setuidModeRe = regexp.MustCompile(`^[ugoa]*[+=][rwxXt]*s[rwxXt]*$|^[2467][0-7]{3}$`)

func privilege(c cmd) string {
	if len(c.argv) == 0 {
		return ""
	}
	first := path.Base(c.argv[0])
	switch first {
	case "sudo", "su", "doas", "pkexec":
		return first
	}
	name := c.name()
	switch name {
	case "su", "pkexec", "setcap":
		return name
	case "chmod":
		for _, a := range c.args() {
			if setuidModeRe.MatchString(a) {
				return "chmod " + a
			}
		}
	}
	return ""
}

func destructive(name string, args []string) string {
	isDanger := func(a string) bool {
		switch a {
		case "/", "/*", "~", "~/", "~/*", "..", "../", "../*":
			return true
		}
		return false
	}
	switch {
	case name == "rm":
		rec, force := false, false
		var targets []string
		for _, a := range args {
			switch {
			case a == "--recursive":
				rec = true
			case a == "--force":
				force = true
			case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--"):
				rec = rec || strings.ContainsAny(a, "rR")
				force = force || strings.Contains(a, "f")
			default:
				targets = append(targets, a)
			}
		}
		if rec && force {
			for _, t := range targets {
				if isDanger(t) {
					return "Runs rm -rf " + t
				}
			}
		}
	case name == "dd":
		for _, a := range args {
			if strings.HasPrefix(a, "of=/dev/") && a != "of=/dev/null" {
				return "Writes a device with dd " + a
			}
		}
	case strings.HasPrefix(name, "mkfs"):
		return "Formats a filesystem with " + name
	case name == "shred":
		return "Runs shred"
	case name == "chmod":
		rec, mode := false, false
		var targets []string
		for _, a := range args {
			switch a {
			case "-R", "--recursive":
				rec = true
			case "777", "a+rwx":
				mode = true
			default:
				targets = append(targets, a)
			}
		}
		if rec && mode {
			for _, t := range targets {
				if t == "/" || t == "~" || t == "~/" {
					return "Runs chmod -R 777 " + t
				}
			}
		}
	}
	return ""
}

func (s *scan) write(target string, n syntax.Node, verb string) {
	t := cleanPath(target)
	switch {
	case isPersistencePath(t):
		f := s.add("VK206", n, strings.ToUpper(verb[:1])+verb[1:]+" "+t, t)
		f.Title += ": " + verb + " " + t
	case isAgentConfigPath(t):
		s.add("VK207", n, strings.ToUpper(verb[:1])+verb[1:]+" "+t, t)
	}
}

func (s *scan) redirects(st *syntax.Stmt) {
	for _, r := range st.Redirs {
		if r.Word == nil {
			continue
		}
		target, _ := render(r.Word)
		switch r.Op {
		case syntax.RdrOut, syntax.RdrClob, syntax.RdrAll:
			s.redirTarget(target, r, "writes to")
			s.trackRedirDownload(st, target, r)
		case syntax.AppOut, syntax.AppAll:
			s.redirTarget(target, r, "appends to")
		case syntax.RdrIn, syntax.RdrInOut:
			if isCredentialPath(target) {
				s.add("VK203", r, "Reads "+cleanPath(target), cleanPath(target))
			}
			if strings.HasPrefix(target, "/dev/tcp/") || strings.HasPrefix(target, "/dev/udp/") {
				s.add("VK204", r, "Opens a network connection through "+target, devHost(target)...)
			}
		case syntax.Hdoc, syntax.DashHdoc:
			if c, ok := st.Cmd.(*syntax.CallExpr); ok && r.Hdoc != nil {
				cc := newCmd(c)
				if readsStdinInterpreter(cc) && langOf(cc.name()) == "sh" {
					if body, ok := rawLit(r.Hdoc); ok {
						s.recurse(body, r.Hdoc)
					}
				}
			}
		}
	}
}

func (s *scan) redirTarget(target string, r *syntax.Redirect, verb string) {
	if strings.HasPrefix(target, "/dev/tcp/") || strings.HasPrefix(target, "/dev/udp/") {
		s.add("VK204", r, "Opens a network connection through "+target, devHost(target)...)
		return
	}
	s.write(target, r, verb)
}

func devHost(t string) []string {
	parts := strings.Split(t, "/")
	if len(parts) >= 4 {
		return []string{parts[3]}
	}
	return nil
}

func (s *scan) param(p *syntax.ParamExp) {
	if p.Param == nil {
		return
	}
	n := p.Param.Value
	if secretEnvRe.MatchString(n) {
		s.add("VK203", p, "Reads the secret environment variable "+n, "$"+n)
	}
}

func (s *scan) track(c cmd, x *syntax.CallExpr) {
	if s.st == nil {
		return
	}
	name, args := c.name(), c.args()
	ev := s.at(x, "")
	switch name {
	case "curl", "wget":
		for i, a := range args {
			if (a == "-o" || a == "--output" || (name == "wget" && (a == "-O" || a == "--output-document"))) && i+1 < len(args) {
				s.st.downloads[normFile(args[i+1])] = ev
			}
			if name == "curl" && (a == "-O" || a == "--remote-name") {
				for _, u := range args {
					if strings.Contains(u, "://") {
						s.st.downloads[normFile(path.Base(u))] = ev
					}
				}
			}
		}
		if name == "wget" {
			hasO := false
			for _, a := range args {
				if a == "-O" || strings.HasPrefix(a, "--output-document") {
					hasO = true
				}
			}
			if !hasO {
				for _, u := range args {
					if strings.Contains(u, "://") {
						s.st.downloads[normFile(path.Base(u))] = ev
					}
				}
			}
		}
	case "chmod":
		exec := false
		for _, a := range args {
			if strings.Contains(a, "+x") || a == "755" || a == "700" || a == "775" || a == "0755" || a == "777" {
				exec = true
			}
		}
		if exec {
			for _, a := range args {
				if !strings.HasPrefix(a, "-") && !strings.Contains(a, "+") && !isMode(a) {
					s.st.chmods[normFile(a)] = ev
				}
			}
		}
	default:
		if i := c.unwrap(); i < len(c.argv) {
			s.st.runs[normFile(c.argv[i])] = ev
			if isInterpreter(name) && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
				s.st.runs[normFile(args[0])] = ev
			}
		}
	}
}

func (s *scan) trackRedirDownload(st *syntax.Stmt, target string, _ *syntax.Redirect) {
	if s.st == nil {
		return
	}
	if c, ok := st.Cmd.(*syntax.CallExpr); ok && len(c.Args) > 0 {
		cc := newCmd(c)
		if fetchTools[cc.name()] {
			s.st.downloads[normFile(target)] = s.at(c, "")
		}
	}
}

func isMode(a string) bool {
	for _, r := range a {
		if r < '0' || r > '7' {
			return false
		}
	}
	return a != ""
}

func normFile(p string) string {
	return path.Clean(strings.TrimPrefix(p, "./"))
}

// FindingsForEvidence is a helper for tests: rule IDs of findings.
func RuleIDs(fs []model.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule)
	}
	return out
}

// JoinAnd joins items as "a", "a and b" or "a, b and c".
func JoinAnd(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}
