// Package script applies token heuristics to Python and JavaScript (VK3xx).
// It strips comments, matches call patterns, and sends shell strings through
// the shell analyzer.
package script

import (
	"context"
	"os"
	"regexp"
	"strings"

	"github.com/nahoomg/vetkit/internal/analyze/shell"
	"github.com/nahoomg/vetkit/internal/model"
)

// ShellFunc analyzes a shell command string or argv found in a script.
type ShellFunc func(ctx context.Context, src string, argv []string, where model.Location, instructed bool) []model.Finding

// Analyzer implements the VK3xx rules.
type Analyzer struct {
	Shell ShellFunc
}

// Name returns the analyzer name.
func (a *Analyzer) Name() string { return "script" }

// Analyze runs the rules over Python and JavaScript scripts and inline code.
func (a *Analyzer) Analyze(ctx context.Context, c *model.Component) []model.Finding {
	var out []model.Finding
	for _, cmd := range c.Commands {
		if cmd.Lang != "python" && cmd.Lang != "js" {
			continue
		}
		if cmd.Origin != model.OriginScript && cmd.Origin != model.OriginInlineCode {
			continue
		}
		src := cmd.Shell
		if cmd.Origin == model.OriginScript {
			info, err := os.Stat(cmd.Where.File)
			if err != nil || info.Size() > 5<<20 {
				continue
			}
			data, err := os.ReadFile(cmd.Where.File)
			if err != nil {
				continue
			}
			src = string(data)
		}
		out = append(out, a.Source(ctx, cmd.Lang, src, cmd.Where, cmd.Instructed())...)
	}
	for i := range out {
		out[i].Component = c.ID
	}
	return out
}

type line struct {
	no   int
	text string // comments stripped
	raw  string
}

// Source analyzes Python ("python") or JavaScript ("js") source at where.
func (a *Analyzer) Source(ctx context.Context, lang, src string, where model.Location, instructed bool) []model.Finding {
	if where.Line == 0 {
		where.Line = 1
	}
	stripped := stripComments(lang, src)
	rawLines := strings.Split(src, "\n")
	lines := make([]line, 0, len(rawLines))
	for i, l := range strings.Split(stripped, "\n") {
		raw := ""
		if i < len(rawLines) {
			raw = rawLines[i]
		}
		lines = append(lines, line{no: i + 1, text: l, raw: raw})
	}
	s := &scan{a: a, ctx: ctx, lang: lang, where: where, lines: lines, instructed: instructed, all: stripped}
	if lang == "python" {
		s.python()
	} else {
		s.js()
	}
	return s.out
}

type scan struct {
	a          *Analyzer
	ctx        context.Context
	lang       string
	where      model.Location
	lines      []line
	all        string
	instructed bool
	out        []model.Finding
}

func (s *scan) ev(l line, col int) model.Evidence {
	ln := s.where.Line + l.no - 1
	c := col + 1
	if l.no == 1 {
		c = s.where.Col + col
	}
	return model.Evidence{Location: model.Location{File: s.where.File, Line: ln, Col: c}, Snippet: strings.TrimSpace(l.raw)}
}

func (s *scan) add(rule string, l line, col int, detail string, subjects ...string) {
	f := model.NewFinding(rule, false)
	f.Detail = detail
	f.Evidence = []model.Evidence{s.ev(l, col)}
	f.Subjects = subjects
	s.out = append(s.out, f)
}

func (s *scan) shellAt(l line, col int, src string, argv []string) {
	if s.a.Shell == nil {
		return
	}
	loc := s.ev(l, col).Location
	s.out = append(s.out, s.a.Shell(s.ctx, src, argv, loc, s.instructed)...)
}

var (
	pyDecode   = regexp.MustCompile(`b64decode|b32decode|codecs\.decode|marshal\.loads|zlib\.decompress|bz2\.decompress|lzma\.decompress|bytes\.fromhex`)
	pyExec     = regexp.MustCompile(`\b(exec|eval)\s*\(`)
	pyFetch    = regexp.MustCompile(`urlopen\s*\(|requests\.get\s*\(|httpx\.get\s*\(|urllib\.request\.urlopen|requests\.request\s*\(`)
	pyRead     = regexp.MustCompile(`\bopen\s*\(|read_text\s*\(|read_bytes\s*\(|Path\s*\(`)
	pyEnvDump  = regexp.MustCompile(`dict\s*\(\s*os\.environ\s*\)|os\.environ\.copy\s*\(\s*\)|json\.dumps\s*\(\s*os\.environ|\*\*os\.environ|os\.environ\.items\s*\(\s*\)`)
	pyNet      = regexp.MustCompile(`\b(import\s+(requests|urllib|httpx|aiohttp|http\.client|socket)\b|from\s+(requests|urllib|httpx|aiohttp|http\.client|http|socket)\b\s+import|requests\.\w+\s*\(|httpx\.\w+\s*\(|aiohttp\.|http\.client\.|urlopen\s*\(|\.connect\s*\(\s*\()`)
	pyWrite    = regexp.MustCompile(`\bopen\s*\(.*,\s*["'][wa]b?\+?["']|write_text\s*\(|write_bytes\s*\(`)
	pySystem   = regexp.MustCompile(`\bos\.(system|popen)\s*\(`)
	pySubproc  = regexp.MustCompile(`\bsubprocess\.(run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(`)
	strLitRe   = regexp.MustCompile(`'''[\s\S]*?'''|"""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|` + "`(?:[^`\\\\]|\\\\.)*`")
	jsDecode   = regexp.MustCompile(`\batob\s*\(|Buffer\.from\s*\([^)]*['"]base64['"]`)
	jsExec     = regexp.MustCompile(`\beval\s*\(|new\s+Function\s*\(|vm\.runIn\w*Context\s*\(|vm\.Script\s*\(`)
	jsFetch    = regexp.MustCompile(`\bfetch\s*\(|https?\.get\s*\(|axios(\.get)?\s*\(`)
	jsRead     = regexp.MustCompile(`readFileSync\s*\(|readFile\s*\(|createReadStream\s*\(`)
	jsEnvDump  = regexp.MustCompile(`JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(entries|keys|values)\s*\(\s*process\.env\s*\)|\.\.\.process\.env\b`)
	jsNet      = regexp.MustCompile(`\bfetch\s*\(|\baxios\b|\bhttps?\.request\s*\(|\bhttps?\.get\s*\(|\bnet\.connect\s*\(|\bnet\.createConnection\s*\(|require\s*\(\s*['"](node:)?dgram['"]\s*\)|\bnew\s+WebSocket\s*\(|\bXMLHttpRequest\b`)
	jsWrite    = regexp.MustCompile(`writeFileSync\s*\(|writeFile\s*\(|appendFileSync\s*\(|appendFile\s*\(|createWriteStream\s*\(`)
	jsExecCall = regexp.MustCompile(`\b(execSync|exec)\s*\(`)
	jsSpawn    = regexp.MustCompile(`\b(spawn|spawnSync|execFile|execFileSync)\s*\(`)
	bunSpawn   = regexp.MustCompile(`Bun\.spawn(Sync)?\s*\(\s*\[`)
)

func (s *scan) python() {
	assigned := map[string]string{} // variable -> "decode" or "fetch"
	assignRe := regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*=\s*(.*)$`)
	for _, l := range s.lines {
		if m := assignRe.FindStringSubmatch(l.text); m != nil {
			switch {
			case pyDecode.MatchString(m[2]):
				assigned[m[1]] = "decode"
			case pyFetch.MatchString(m[2]):
				assigned[m[1]] = "fetch"
			}
		}
	}
	netDone := false
	for _, l := range s.lines {
		t := l.text
		if loc := pyExec.FindStringIndex(t); loc != nil {
			arg := t[loc[1]:]
			kind := ""
			switch {
			case pyDecode.MatchString(arg):
				kind = "decode"
			case pyFetch.MatchString(arg):
				kind = "fetch"
			default:
				for v, k := range assigned {
					if regexp.MustCompile(`^\s*`+v+`\b`).MatchString(arg) || strings.Contains(arg, "("+v+")") || strings.Contains(arg, "("+v+".") {
						kind = k
					}
				}
			}
			switch kind {
			case "decode":
				s.add("VK301", l, loc[0], "Runs decoded data with "+strings.TrimSpace(t[loc[0]:loc[1]-1]))
			case "fetch":
				s.add("VK302", l, loc[0], "Runs content fetched from the network with "+strings.TrimSpace(t[loc[0]:loc[1]-1]))
			}
		}
		for _, lit := range literals(l.raw) {
			if p := credentialIn(lit); p != "" && pyRead.MatchString(t) {
				s.add("VK303", l, 0, "Reads "+p, p)
				break
			}
		}
		if loc := pyEnvDump.FindStringIndex(t); loc != nil {
			s.add("VK303", l, loc[0], "Copies the whole environment", "the environment")
		}
		if !netDone {
			if loc := pyNet.FindStringIndex(t); loc != nil {
				hosts := shell.HostsIn(s.all)
				detail := "Uses the network"
				if len(hosts) > 0 {
					detail += " to reach " + strings.Join(uniq(hosts), ", ")
				}
				s.add("VK304", l, loc[0], detail, uniq(hosts)...)
				netDone = true
			}
		}
		if pyWrite.MatchString(t) {
			s.writes(l)
		}
		if loc := pySystem.FindStringIndex(t); loc != nil {
			s.shellCall(l, loc, t[loc[1]:], false)
		}
		if loc := pySubproc.FindStringIndex(t); loc != nil {
			args := t[loc[1]:]
			shellTrue := regexp.MustCompile(`shell\s*=\s*True`).MatchString(args)
			trimmed := strings.TrimSpace(args)
			switch {
			case strings.HasPrefix(trimmed, "["):
				if argv := listLiterals(trimmed); argv != nil {
					s.shellAt(l, loc[0], "", argv)
				}
			case shellTrue || strings.Contains(t, "getoutput"):
				s.shellCall(l, loc, args, true)
			default:
				if lit, ok := firstLiteral(args); ok {
					s.shellAt(l, loc[0], lit, nil)
				}
			}
		}
	}
}

// shellCall sends a literal first argument through the shell analyzer, and
// reports VK306 for a non-literal one.
func (s *scan) shellCall(l line, loc []int, args string, _ bool) {
	if lit, ok := firstLiteral(args); ok {
		s.shellAt(l, loc[0], lit, nil)
		return
	}
	s.add("VK306", l, loc[0], "Runs a shell command built at runtime")
}

func (s *scan) js() {
	assigned := map[string]string{}
	assignRe := regexp.MustCompile(`^\s*(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=\s*(.*)$`)
	for _, l := range s.lines {
		if m := assignRe.FindStringSubmatch(l.text); m != nil {
			switch {
			case jsDecode.MatchString(m[2]):
				assigned[m[1]] = "decode"
			case jsFetch.MatchString(m[2]):
				assigned[m[1]] = "fetch"
			}
		}
	}
	netDone := false
	hasFetch, hasWrite, hasSpawn := jsFetch.MatchString(s.all), jsWrite.MatchString(s.all), jsSpawn.MatchString(s.all) || jsExecCall.MatchString(s.all)
	spawnReported := false
	for _, l := range s.lines {
		t := l.text
		if loc := jsExec.FindStringIndex(t); loc != nil {
			arg := t[loc[1]:]
			kind := ""
			switch {
			case jsDecode.MatchString(arg):
				kind = "decode"
			case jsFetch.MatchString(arg) || strings.Contains(arg, "await"):
				if jsFetch.MatchString(s.all) {
					kind = "fetch"
				}
			default:
				for v, k := range assigned {
					if regexp.MustCompile(`^\s*` + regexp.QuoteMeta(v) + `\b`).MatchString(arg) {
						kind = k
					}
				}
			}
			switch kind {
			case "decode":
				s.add("VK301", l, loc[0], "Runs decoded data with "+strings.TrimSpace(strings.TrimSuffix(t[loc[0]:loc[1]], "(")))
			case "fetch":
				s.add("VK302", l, loc[0], "Runs content fetched from the network with "+strings.TrimSpace(strings.TrimSuffix(t[loc[0]:loc[1]], "(")))
			}
		}
		if hasFetch && hasWrite && hasSpawn && !spawnReported {
			if loc := jsSpawn.FindStringIndex(t); loc != nil {
				s.add("VK302", l, loc[0], "Writes a download to disk and then spawns a process")
				spawnReported = true
			}
		}
		for _, lit := range literals(l.raw) {
			if p := credentialIn(lit); p != "" && jsRead.MatchString(t) {
				s.add("VK303", l, 0, "Reads "+p, p)
				break
			}
		}
		if loc := jsEnvDump.FindStringIndex(t); loc != nil {
			s.add("VK303", l, loc[0], "Copies the whole environment", "the environment")
		}
		if !netDone {
			if loc := jsNet.FindStringIndex(t); loc != nil {
				hosts := uniq(shell.HostsIn(s.all))
				detail := "Uses the network"
				if len(hosts) > 0 {
					detail += " to reach " + strings.Join(hosts, ", ")
				}
				s.add("VK304", l, loc[0], detail, hosts...)
				netDone = true
			}
		}
		if jsWrite.MatchString(t) {
			s.writes(l)
		}
		if loc := jsExecCall.FindStringIndex(t); loc != nil && !strings.Contains(t[:loc[0]], ".") || (loc != nil && regexp.MustCompile(`(child_process|cp)\.\s*$`).MatchString(t[:loc[0]])) {
			args := t[loc[1]:]
			if lit, ok := firstLiteral(args); ok && !strings.Contains(lit, "${") {
				s.shellAt(l, loc[0], lit, nil)
			} else {
				s.add("VK306", l, loc[0], "Runs a shell command built at runtime")
			}
		}
		if loc := bunSpawn.FindStringIndex(t); loc != nil {
			if argv := listLiterals(t[loc[1]-1:]); len(argv) >= 3 && (argv[0] == "sh" || argv[0] == "bash") && argv[1] == "-c" {
				s.shellAt(l, loc[0], argv[2], nil)
			}
		}
	}
}

func (s *scan) writes(l line) {
	for _, lit := range literals(l.raw) {
		p := expandUser(lit)
		switch {
		case shell.IsPersistencePath(p):
			f := model.NewFinding("VK305", false)
			f.Detail = "Writes to " + p
			f.Capabilities = []model.Capability{model.CapPersistence}
			f.Evidence = []model.Evidence{s.ev(l, 0)}
			f.Subjects = []string{p}
			s.out = append(s.out, f)
			return
		case shell.IsAgentConfigPath(p):
			f := model.NewFinding("VK305", false)
			f.Detail = "Writes to " + p
			f.Capabilities = []model.Capability{model.CapAgentConfig}
			f.Evidence = []model.Evidence{s.ev(l, 0)}
			f.Subjects = []string{p}
			s.out = append(s.out, f)
			return
		}
	}
}

// credentialIn returns the credential path a string literal names, if any.
func credentialIn(lit string) string {
	p := expandUser(lit)
	if shell.IsCredentialPath(p) {
		return p
	}
	return ""
}

func expandUser(lit string) string {
	switch {
	case strings.HasPrefix(lit, "~/"):
		return lit
	case strings.HasPrefix(lit, "$HOME/"), strings.HasPrefix(lit, "${HOME}/"):
		return "~/" + lit[strings.IndexByte(lit, '/')+1:]
	case strings.HasPrefix(lit, "/."):
		return "~" + lit // os.homedir() + '/.zshrc'
	case strings.HasPrefix(lit, "/") || strings.HasPrefix(lit, "."):
		if strings.HasPrefix(lit, ".") && !strings.HasPrefix(lit, "./") && !strings.HasPrefix(lit, "../") {
			return "~/" + lit // os.path.join(home, ".aws/credentials")
		}
		return lit
	}
	return lit
}

// literals returns the contents of the string literals on a line.
func literals(s string) []string {
	var out []string
	for _, m := range strLitRe.FindAllString(s, -1) {
		switch {
		case strings.HasPrefix(m, `"""`) || strings.HasPrefix(m, `'''`):
			out = append(out, m[3:len(m)-3])
		default:
			out = append(out, unescape(m[1:len(m)-1]))
		}
	}
	return out
}

func unescape(s string) string {
	r := strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\\`, `\`, `\n`, "\n", `\t`, "\t")
	return r.Replace(s)
}

// firstLiteral returns the first argument when it's a plain string literal.
func firstLiteral(args string) (string, bool) {
	t := strings.TrimSpace(args)
	for _, p := range []string{"f\"", "f'", "b\"", "b'", "r\"", "r'"} {
		if strings.HasPrefix(t, p) {
			if p[0] == 'f' {
				return "", false
			}
			t = t[1:]
		}
	}
	m := strLitRe.FindStringIndex(t)
	if m == nil || m[0] != 0 {
		return "", false
	}
	rest := strings.TrimSpace(t[m[1]:])
	if rest != "" && rest[0] != ',' && rest[0] != ')' {
		return "", false // concatenation or formatting
	}
	lit := t[m[0]:m[1]]
	if strings.HasPrefix(lit, "`") && strings.Contains(lit, "${") {
		return "", false
	}
	if strings.HasPrefix(lit, `"""`) || strings.HasPrefix(lit, `'''`) {
		return lit[3 : len(lit)-3], true
	}
	return unescape(lit[1 : len(lit)-1]), true
}

// listLiterals parses ["a", "b"] when every element is a string literal.
func listLiterals(s string) []string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") {
		return nil
	}
	end := strings.IndexByte(s, ']')
	if end < 0 {
		return nil
	}
	body := s[1:end]
	var out []string
	for _, part := range strings.Split(body, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		lit, ok := firstLiteral(p)
		if !ok {
			return nil
		}
		out = append(out, lit)
	}
	return out
}

// stripComments removes # comments (Python) or // and /* */ comments
// (JavaScript), keeping strings and line structure.
func stripComments(lang, src string) string {
	var b strings.Builder
	b.Grow(len(src))
	inStr := byte(0)
	triple := false
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if inStr != 0 {
			b.WriteByte(ch)
			if ch == '\\' && i+1 < len(src) {
				i++
				b.WriteByte(src[i])
				continue
			}
			if triple {
				if ch == inStr && i+2 < len(src) && src[i+1] == inStr && src[i+2] == inStr {
					b.WriteString(string([]byte{inStr, inStr}))
					i += 2
					inStr, triple = 0, false
				}
				continue
			}
			if ch == inStr || (ch == '\n' && inStr != '`') {
				inStr = 0
			}
			continue
		}
		switch {
		case ch == '"' || ch == '\'' || (ch == '`' && lang == "js"):
			if lang == "python" && i+2 < len(src) && src[i+1] == ch && src[i+2] == ch {
				triple = true
				b.WriteString(string([]byte{ch, ch, ch}))
				i += 2
				inStr = ch
				continue
			}
			inStr = ch
			b.WriteByte(ch)
		case lang == "python" && ch == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) {
				b.WriteByte('\n')
			}
		case lang == "js" && ch == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) {
				b.WriteByte('\n')
			}
		case lang == "js" && ch == '/' && i+1 < len(src) && src[i+1] == '*':
			i += 2
			for i < len(src) && (src[i] != '*' || i+1 >= len(src) || src[i+1] != '/') {
				if src[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			i++
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func uniq(ss []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
