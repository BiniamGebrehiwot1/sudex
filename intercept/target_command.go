package intercept

import (
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Bare host names in shell commands. A file name is a valid host name, so a name
// without a scheme or a port counts as a target only where a known network client
// takes one: nmap app.example.com is read, python3 x.py and cat notes.txt are not.
//
// What stays unread, besides everything a command computes at run time: programs
// that are not listed here, names of one label (nc db 5432), lists read from a file
// (nmap -iL hosts.txt), and names handed to a script.

// netClients are the programs whose words name hosts.
var netClients = strSet(
	"curl", "wget", "http", "https", "xh", "httpie", "websocat", "wscat", "grpcurl", "aria2c", "axel", "lynx", "w3m", "links",
	"nmap", "masscan", "rustscan", "naabu", "unicornscan", "zmap", "nping", "hping3", "ping", "ping4", "ping6", "fping", "arping",
	"traceroute", "traceroute6", "tracepath", "mtr", "tcptraceroute",
	"nc", "ncat", "netcat", "socat", "telnet", "ssh", "ftp", "sftp", "lftp", "tftp", "ssh-keyscan", "ssh-copy-id", "ssh-audit", "autossh",
	"ffuf", "gobuster", "feroxbuster", "dirb", "dirbuster", "dirsearch", "wfuzz", "nikto", "whatweb", "wafw00f", "wpscan", "joomscan",
	"droopescan", "sqlmap", "nuclei", "httpx", "httprobe", "katana", "hakrawler", "gospider", "gowitness", "aquatone", "arjun", "dalfox",
	"xsstrike", "commix", "tplmap", "jaeles", "ghauri", "nosqlmap", "smuggler", "corsy", "skipfish", "zap-cli", "cewl", "kiterunner", "kr",
	"sslscan", "sslyze", "testssl", "openssl", "tlsx",
	"hydra", "medusa", "ncrack", "patator", "crowbar", "kerbrute", "crackmapexec", "cme", "netexec", "nxc",
	"smbclient", "smbmap", "enum4linux", "enum4linux-ng", "rpcclient", "ldapsearch", "bloodhound-python", "evil-winrm", "certipy",
	"xfreerdp", "rdesktop", "vncviewer", "responder", "nbtscan", "rpcinfo", "showmount", "mount.nfs",
	"mysql", "mysqladmin", "psql", "pg_isready", "redis-cli", "mongo", "mongosh", "sqlcmd", "sqlplus", "cqlsh", "memcstat", "mosquitto_sub", "mosquitto_pub",
	"onesixtyone", "snmpwalk", "snmpget", "snmpbulkwalk", "snmp-check", "ike-scan", "svmap", "sipvicious_svmap", "smtp-user-enum", "swaks", "sipsak",
)

// hostPathClients name a host only as [user@]host:path; their other words are files.
var hostPathClients = strSet("scp", "rsync", "git")

// clientSkipFlags are the options whose value is never a host, for every client.
var clientSkipFlags = strSet(
	"-o", "--output", "-H", "--header", "-A", "--user-agent", "--script", "--script-args", "-iL", "-oN", "-oX", "-oG", "-oA", "-oS",
	"-w", "--wordlist", "-i", "--output-document", "-E", "--cacert", "--capath", "--cert", "--key", "--excludefile", "--exclude",
	"--config", "-K",
)

// clientSkipFlagsOf adds the options that mean something else to other clients
// (-u is a user to curl and the URL to ffuf).
var clientSkipFlagsOf = map[string]map[string]bool{
	"curl": strSet("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json", "-u", "--user", "-b", "--cookie",
		"-c", "--cookie-jar", "-F", "--form", "--form-string", "-T", "--upload-file", "-e", "--referer", "-X", "--request", "-D", "--dump-header",
		"-m", "--max-time", "--range", "-r", "--trace", "--trace-ascii", "--stderr", "--url-query"),
	"wget":     strSet("-O", "-P", "--directory-prefix", "--post-data", "--post-file", "--body-data", "--user", "--password", "--referer", "-a", "--append-output"),
	"ssh":      strSet("-F", "-l", "-S", "-o", "-c", "-m", "-b"),
	"nikto":    strSet("-Format", "-output", "-useragent", "-id"),
	"sqlmap":   strSet("--data", "--cookie", "--referer", "-p", "-r", "-D", "-T", "-C", "--dbms", "--tamper"),
	"ffuf":     strSet("-d", "-b", "-of", "-od", "-X"),
	"gobuster": strSet("-a", "-c", "-x"),
	"hydra":    strSet("-l", "-L", "-p", "-P", "-C"),
	"nuclei":   strSet("-t", "-templates", "-l", "-list"),
	"httpx":    strSet("-l", "-list"),
	"openssl":  strSet("-servername", "-CAfile", "-cert", "-in", "-out", "-starttls", "-subj"),
	"mysql":    strSet("-u", "-e", "-D"),
	"psql":     strSet("-U", "-c", "-d", "-f"),
	"swaks":    strSet("--to", "--from", "--body", "--data", "--attach"),
}

// clientInterpreters run a client shipped as a script: python3 sqlmap.py -u host.
var clientInterpreters = strSet("python", "python2", "python3", "ruby", "perl", "node", "php", "bash", "sh", "java", "pypy3")

// clientLaunchers run the command that follows and are not among wrapperSpecs.
var clientLaunchers = map[string]string{ // launcher -> short options that take a value
	"proxychains": "f", "proxychains4": "f", "torsocks": "aPup", "tsocks": "", "torify": "", "sshpass": "pfde", "unbuffer": "",
}

// notHostSuffix are last labels that are file extensions and no top-level domain.
var notHostSuffix = strSet(
	"txt", "json", "jsonl", "ndjson", "xml", "html", "htm", "xhtml", "php", "asp", "aspx", "jsp", "jspx", "js", "mjs", "jsx", "ts", "tsx", "css", "csv", "tsv",
	"log", "conf", "cfg", "cnf", "ini", "yaml", "yml", "toml", "lock", "env", "har", "pcap", "pcapng", "cap", "gnmap", "nmap", "pem", "key", "crt", "cer", "csr", "der",
	"pfx", "p12", "jks", "gz", "tgz", "bz2", "xz", "tar", "rar", "jar", "war", "ear", "exe", "dll", "bin", "elf", "iso", "img", "png", "jpg", "jpeg", "gif",
	"svg", "ico", "webp", "pdf", "doc", "docx", "xls", "xlsx", "pptx", "sql", "sqlite", "db", "dump", "bak", "old", "orig", "tmp", "swp", "out", "err", "nse",
	"rules", "rb", "go", "java", "class", "cpp", "hpp", "lua", "bat", "ps1", "vbs", "wsdl", "xsd", "req", "res", "lst", "dic", "list", "wordlist", "cookies",
	"http", "tpl", "tmpl", "pid", "sock", "pot", "cgi", "action", "svc", "ashx", "asmx",
)

// maybeFileSuffix are top-level domains that are also common file extensions. They
// are read as a host only where nothing but a host is expected.
var maybeFileSuffix = strSet("py", "sh", "pl", "rs", "md", "zip", "mov", "cc", "so", "ps", "app", "do", "pub", "ms")

const (
	opaque       = "\x00" // stands for what the shell computes at run time
	maxWordReads = 16     // readings kept of one word (loop items, reassigned names)
	maxReadLen   = 4 << 10
)

var (
	reDevTCP   = regexp.MustCompile(`/dev/(?:tcp|udp)/([A-Za-z0-9._-]+)/(\d{1,5})\b`)
	reTopLevel = regexp.MustCompile(`^(?:[a-z]{2,24}|xn--[a-z0-9-]+)$`)
)

// scanCommand reads the bare host names of a shell command. The command does not
// have to parse: a shell runs the lines before a syntax error, so each line is then
// read on its own.
func (l *targetList) scanCommand(command string) {
	for _, m := range reDevTCP.FindAllStringSubmatch(command, -1) {
		if host, ok := bareHost(m[1], true); ok {
			l.add(Target{Kind: TargetDomain, Host: host, Port: validPort(m[2])})
		}
	}
	l.scanShell(command, 0)
}

func (l *targetList) scanShell(command string, depth int) {
	f, err := parseShell(command)
	if err == nil {
		l.scanShellFile(f, depth)
		return
	}
	if strings.Contains(command, "\n") {
		for _, line := range strings.Split(command, "\n") {
			if f, err := parseShell(line); err == nil {
				l.scanShellFile(f, depth)
			}
		}
	}
}

func parseShell(command string) (*syntax.File, error) {
	return syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
}

// shellScan is the reading of one parsed command.
type shellScan struct {
	list  *targetList
	depth int
	vars  map[string][]string // the literal values a name was given, in any order
}

func (l *targetList) scanShellFile(f *syntax.File, depth int) {
	s := &shellScan{list: l, depth: depth, vars: map[string][]string{}}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Assign:
			if n.Name != nil && n.Value != nil {
				s.vars[n.Name.Value] = appendReads(s.vars[n.Name.Value], s.reads(n.Value)...)
			}
		case *syntax.ForClause:
			if it, ok := n.Loop.(*syntax.WordIter); ok && it.Name != nil {
				for _, w := range it.Items {
					for _, v := range s.reads(w) {
						s.vars[it.Name.Value] = appendReads(s.vars[it.Name.Value], strings.Fields(v)...)
					}
				}
			}
		case *syntax.CallExpr:
			s.call(s.words(n.Args))
		case *syntax.BinaryCmd:
			if (n.Op == syntax.Pipe || n.Op == syntax.PipeAll) && s.hasClient(n.Y) {
				s.printed(n.X)
			}
		case *syntax.Stmt:
			if n.Cmd != nil && len(n.Redirs) > 0 && s.hasClient(n) {
				for _, r := range n.Redirs {
					if r.Op == syntax.WordHdoc && r.Word != nil {
						s.text(s.reads(r.Word))
					} else if r.Hdoc != nil {
						s.text(s.reads(r.Hdoc))
					}
				}
			}
		}
		return true
	})
}

// word is one argument: every reading the scan has of it.
type word struct {
	reads []string
	call  callWord
}

func (s *shellScan) words(args []*syntax.Word) []word {
	out := make([]word, len(args))
	for i, w := range args {
		out[i] = word{reads: s.reads(w), call: callWordOf(w)}
	}
	return out
}

func appendReads(list []string, more ...string) []string {
	for _, m := range more {
		if len(list) >= maxWordReads {
			break
		}
		list = append(list, m)
	}
	return list
}

// reads expands a word with the names the command itself assigned. What the scan
// cannot know is kept as a marker, so a host it is part of is never guessed.
func (s *shellScan) reads(w *syntax.Word) []string { return s.parts(w.Parts, false) }

func (s *shellScan) parts(parts []syntax.WordPart, quoted bool) []string {
	out := []string{""}
	join := func(tails []string) {
		var next []string
		for _, head := range out {
			for _, tail := range tails {
				if len(head)+len(tail) > maxReadLen {
					next = appendReads(next, opaque)
					continue
				}
				next = appendReads(next, head+tail)
			}
		}
		out = next
	}
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			v := ""
			if quoted {
				v = unescapeDblQuotedLit(p.Value)
			} else if u, ok := unescapeBareLit(p.Value); ok {
				v = u
			} else {
				// A glob or a brace list. The text around it still ends a host name.
				v = strings.Map(func(r rune) rune {
					if strings.ContainsRune("*?[]{}~\\", r) {
						return 0
					}
					return r
				}, p.Value)
			}
			join([]string{v})
		case *syntax.SglQuoted:
			join([]string{p.Value})
		case *syntax.DblQuoted:
			join(s.parts(p.Parts, true))
		case *syntax.ParamExp:
			values := []string{opaque}
			if p.Param != nil && !p.Excl && !p.Length && !p.Width && p.Index == nil && p.Slice == nil && p.Repl == nil && p.Exp == nil {
				if known := s.vars[p.Param.Value]; len(known) > 0 {
					values = known
				}
			}
			join(values)
		default:
			join([]string{opaque})
		}
	}
	return out
}

func isClient(prog string) bool { return netClients[prog] || strings.HasPrefix(prog, "impacket-") }

// client strips launchers off a call and returns the network client it runs. An
// ambiguous launcher option gives several readings; all are suffixes of the same
// words, so each suffix is tried once.
func (s *shellScan) client(args []word) (prog string, rest []word, ok bool) {
	plain := make([]callWord, len(args))
	for i, w := range args {
		plain[i] = w.call
	}
	at, prog := clientAt(plain, 0, map[int]bool{})
	if at < 0 {
		return "", nil, false
	}
	return prog, args[at:], true
}

// maxLauncherReads bounds the suffixes of one call that are tried.
const maxLauncherReads = 64

// clientAt returns the index of the first argument of the client that args[i:]
// runs, and its name; -1 when there is none.
func clientAt(args []callWord, i int, tried map[int]bool) (int, string) {
	if i >= len(args) || tried[i] || len(tried) >= maxLauncherReads || !args[i].Literal {
		return -1, ""
	}
	tried[i] = true
	prog := path.Base(args[i].Value)
	name := strings.TrimSuffix(prog, ".sh")
	if isClient(name) || hostPathClients[name] {
		return i + 1, name
	}
	rest := args[i+1:]
	if clientInterpreters[prog] && len(rest) > 0 && rest[0].Literal {
		script := path.Base(rest[0].Value)
		if name := strings.TrimSuffix(script, path.Ext(script)); name != script && isClient(name) {
			return i + 2, name
		}
	}
	if valued, launcher := clientLaunchers[prog]; launcher {
		return clientAt(args, len(args)-len(skipLauncherFlags(rest, valued)), tried)
	}
	for _, cand := range stripOneWrapperCandidates(prog, rest) {
		if at, name := clientAt(args, len(args)-len(cand), tried); at >= 0 {
			return at, name
		}
	}
	return -1, ""
}

func skipLauncherFlags(args []callWord, valued string) []callWord {
	for len(args) > 0 && args[0].Literal && strings.HasPrefix(args[0].Value, "-") {
		flag := args[0].Value
		args = args[1:]
		if len(flag) == 2 && strings.Contains(valued, flag[1:]) && len(args) > 0 {
			args = args[1:]
		}
	}
	return args
}

func (s *shellScan) call(args []word) {
	if len(args) == 0 {
		return
	}
	if payload, ok := shellPayload(args); ok && s.depth < argvMaxNestedPayloads {
		s.list.scanShell(payload, s.depth+1)
		return
	}
	prog, rest, ok := s.client(args)
	if !ok {
		return
	}
	afterFlag := ""
	for _, w := range rest {
		flag := afterFlag
		afterFlag = ""
		for _, v := range w.reads {
			if strings.HasPrefix(v, "-") {
				afterFlag = v
				if name, value, found := strings.Cut(v, "="); found {
					afterFlag = ""
					if !skipsValue(prog, name) {
						s.host(prog, value, false)
					}
				}
				continue
			}
			if flag != "" && skipsValue(prog, flag) {
				continue
			}
			s.host(prog, v, flag == "")
		}
	}
}

// shellPayload returns the command string of sh -c and eval, wrappers included.
func shellPayload(args []word) (string, bool) {
	plain := make([]callWord, len(args))
	for i, w := range args {
		plain[i] = w.call
	}
	for hops := 0; hops < 8 && len(plain) > 0 && plain[0].Literal; hops++ {
		prog := path.Base(plain[0].Value)
		if prog == "eval" {
			return evalPayload(plain[1:])
		}
		if isShellWrapper(prog) {
			return shellDashCPayload(plain[1:])
		}
		cands := stripOneWrapperCandidates(prog, plain[1:])
		if len(cands) == 0 {
			return "", false
		}
		plain = cands[0]
	}
	return "", false
}

func skipsValue(prog, flag string) bool {
	return clientSkipFlags[flag] || clientSkipFlagsOf[prog][flag]
}

// host reads one value as [user@]host[/path]. sure is whether nothing but a host
// belongs there. Values with a scheme or a port are read by scan.
func (s *shellScan) host(prog, value string, sure bool) {
	if strings.Contains(value, "://") || strings.ContainsAny(value, " \t\n") {
		return
	}
	if hostPathClients[prog] {
		host, _, found := strings.Cut(value, ":")
		if !found || strings.ContainsAny(host, "/"+opaque) || prog == "git" && !strings.Contains(host, "@") {
			return
		}
		value, sure = host, true
	}
	if i := strings.IndexAny(value, "/?#"); i >= 0 {
		value = value[:i]
	}
	value = value[strings.LastIndexByte(value, '@')+1:]
	if host, port, found := strings.Cut(value, ":"); found {
		if validPort(port) != 0 {
			return
		}
		value = host
	}
	if host, ok := bareHost(value, sure); ok {
		s.list.add(Target{Kind: TargetDomain, Host: host})
	}
}

// bareHost reports whether a word is a host name of at least two labels.
func bareHost(v string, sure bool) (string, bool) {
	if strings.Contains(v, opaque) {
		return "", false
	}
	if strings.EqualFold(v, "localhost") {
		return "localhost", true
	}
	if !strings.Contains(strings.Trim(v, "."), ".") || strings.HasPrefix(v, ".") {
		return "", false
	}
	kind, host, ok := normalizeHost(v, false)
	if !ok || kind != TargetDomain || !validHostname(host) {
		return "", false
	}
	top := host[strings.LastIndexByte(host, '.')+1:]
	if !reTopLevel.MatchString(top) || notHostSuffix[top] || !sure && maybeFileSuffix[top] {
		return "", false
	}
	return host, true
}

func (s *shellScan) hasClient(n syntax.Node) bool {
	found := false
	syntax.Walk(n, func(n syntax.Node) bool {
		if c, ok := n.(*syntax.CallExpr); ok && !found {
			_, _, found = s.client(s.words(c.Args))
		}
		return !found
	})
	return found
}

// printed reads what a command writes into a client: echo app.example.com | httpx.
func (s *shellScan) printed(n syntax.Node) {
	syntax.Walk(n, func(n syntax.Node) bool {
		if c, ok := n.(*syntax.CallExpr); ok && len(c.Args) > 1 {
			if prog := callWordOf(c.Args[0]); prog.Literal && (prog.Value == "echo" || prog.Value == "printf") {
				for _, w := range c.Args[1:] {
					s.text(s.reads(w))
				}
			}
		}
		return true
	})
}

func (s *shellScan) text(reads []string) {
	for _, text := range reads {
		for _, v := range strings.Fields(strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\r`, "\r").Replace(text)) {
			s.host("", v, false)
		}
	}
}
