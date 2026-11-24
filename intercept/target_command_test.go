package intercept

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestExtractBareHostOfNetworkClient(t *testing.T) {
	host := func(names ...string) (out []Target) {
		for _, n := range names {
			out = append(out, Target{TargetDomain, n, 0})
		}
		return out
	}
	app := host("app.example.com")
	for _, c := range []struct {
		cmd  string
		want []Target
	}{
		{"nmap app.example.com", app},
		{"nmap -sV -p- -oA out.example.txt App.Example.com.", app},
		{"ping -c1 app.example.com", app},
		{"curl app.example.com/login?next=x", app},
		{"curl -s -o page.html -H 'Host: x.example.org' app.example.com", app},
		{"curl -d a.example.org -u bob:x.example.org app.example.com", app},
		{"/usr/bin/nmap app.example.com", app},
		{"ssh -i id.pem root@app.example.com id", app},
		{"mysql --host=db.example.com -uroot", host("db.example.com")},
		{"openssl s_client -connect app.example.com", app},
		{"sqlmap -u app.example.com/x?id=1 --batch", app},
		{"python3 sqlmap.py -u app.example.com", app},
		{"python3 ./tools/dirsearch.py -u app.example.com -w words.txt", app},
		{"scp report.pdf user@app.example.com:/tmp/", app},
		{"rsync -a ./dir.d app.example.com:/srv", app},
		{"git clone git@code.example.com:team/repo.git", host("code.example.com")},
		{"impacket-smbclient u:p@dc.example.com", host("dc.example.com")},
		{"curl https://app.example.com/ other.example.com", append([]Target{{TargetDomain, "app.example.com", 443}}, host("other.example.com")...)},
		// Launchers, shells and compound commands.
		{"sudo -u root nmap app.example.com", app},
		{"timeout 60 proxychains4 -q nmap app.example.com | tee out.log", app},
		{"cd /tmp && FOO=1 nmap app.example.com; ls README.md", app},
		{`bash -c "nmap app.example.com"`, app},
		{`sudo sh -c 'curl app.example.com'`, app},
		{`eval "nmap app.example.com"`, app},
		{"(nmap app.example.com &) ; echo $(curl b.example.com)", host("app.example.com", "b.example.com")},
		// Names the command itself assigns, loops and pipes.
		{"H=app.example; curl $H.com", app},
		{`T="app.example.com"; nmap "$T"`, app},
		{"for h in a.example.com b.example.com; do nmap $h; done", host("a.example.com", "b.example.com")},
		{`L="a.example.com b.example.com"; for h in $L; do nmap $h; done`, host("a.example.com", "b.example.com")},
		{"for p in x y; do curl app.example.com/$p; done", app},
		{"echo app.example.com | httpx -silent", app},
		{`printf 'a.example.com\nb.example.com\n' | nuclei -t cves/`, host("a.example.com", "b.example.com")},
		{"httpx <<< app.example.com", app},
		{"httpx <<EOF\na.example.com\nb.example.com\nEOF", host("a.example.com", "b.example.com")},
		{"exec 3<>/dev/tcp/app.example.com/8080", []Target{{TargetDomain, "app.example.com", 8080}}},
		// A shell runs what precedes a syntax error.
		{"nmap app.example.com\nfi )", app},
	} {
		wantTargets(t, c.cmd, targetsOf("Bash", command(c.cmd)), c.want...)
	}
	wantTargets(t, "shell_send", targetsOf("shell_send", map[string]string{"text": "nmap app.example.com\n"}), app...)
}

func TestExtractBareHostIgnoresFilesAndOptions(t *testing.T) {
	for _, cmd := range []string{
		"nmap -iL targets.example.com", "curl -o app.example.com.html file:///etc/hosts", "curl --version", "nmap --script http-enum.nse",
		"ffuf -w words.example.com -o out.json", "scp a.txt b.txt", "git clone ./repo.example.com", "git log v1.example",
		"wget -i urls.txt -O out.example.com", "nuclei -t cves/x.yaml -l hosts.txt", "ssh -V", "cat notes.txt | grep app.example.com",
		"echo app.example.com > hosts.txt", "echo app.example.com | tee hosts", "sqlmap -r request.req", "curl -K config.py", "http --version", "nc -lvnp 4444",
	} {
		wantTargets(t, cmd, targetsOf("Bash", command(cmd)))
	}
}

// The scan runs on model-written text before anything is approved: no input may
// make it fail or take long.
func TestExtractBareHostBounded(t *testing.T) {
	start := time.Now()
	doubling := "v0=xxxxxxxx;"
	for n := 1; n < 60; n++ {
		doubling += fmt.Sprintf("v%d=$v%d$v%d;", n, n-1, n-1)
	}
	for _, cmd := range []string{
		doubling + "curl $v59.example.com",
		strings.Repeat("sudo -Z ", 300) + "nmap app.example.com",
		"a=x;" + strings.Repeat("a=$a$a;", 60) + "curl $a.example.com",
		strings.Repeat("xargs -l ", 200) + "curl b.example.com",
		strings.Repeat("$(", 400), strings.Repeat("(", 2000), "\x00\xff`", strings.Repeat("echo a|", 300) + "httpx",
	} {
		_ = targetsOf("Bash", command(cmd))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("scan took %v", d)
	}
}
