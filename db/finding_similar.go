package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// A finding looks like an earlier one when both name the same weakness on the same
// endpoint. The check is deterministic and only ever warns: two findings on one
// endpoint that name different parameters are different defects, and nothing is
// merged, hidden or refused because of it.

// The comparison runs inside the transaction that records the finding, on text agents
// wrote, so what is read of each finding and how many are read is bounded.
const (
	maxSimilarCandidates = 100
	maxSimilarTitle      = 300     // of the class and the name
	maxSimilarSummary    = 2 << 10 // of the summary
	maxSimilarEvidence   = 4 << 10 // of the evidence
)

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// vulnClassAliases maps the spellings agents use to one class. The first match wins, so
// the specific ones come first.
var vulnClassAliases = []struct {
	class string
	re    *regexp.Regexp
}{
	{"nosqli", regexp.MustCompile(`\bcwe-?943\b|nosql`)},
	{"sqli", regexp.MustCompile(`\bcwe-?89\b|\bsqli\b|sql[ _-]?inj`)},
	{"xss", regexp.MustCompile(`\bcwe-?(79|80|87)\b|\bxss\b|cross[ _-]?site[ _-]?script`)},
	{"csrf", regexp.MustCompile(`\bcwe-?352\b|\bcsrf\b|cross[ _-]?site[ _-]?request`)},
	{"idor", regexp.MustCompile(`\bcwe-?(639|566)\b|\bidor\b|\bbola\b|insecure[ _-]?direct[ _-]?object|object[ _-]?level[ _-]?auth`)},
	{"ssrf", regexp.MustCompile(`\bcwe-?918\b|\bssrf\b|server[ _-]?side[ _-]?request`)},
	{"xxe", regexp.MustCompile(`\bcwe-?611\b|\bxxe\b|xml[ _-]?external`)},
	{"ssti", regexp.MustCompile(`\bcwe-?1336\b|\bssti\b|template[ _-]?inj`)},
	{"rce", regexp.MustCompile(`\bcwe-?(77|78|94|95)\b|\brce\b|(command|code)[ _-]?(inj|exec)|remote[ _-]?code`)},
	{"deserialization", regexp.MustCompile(`\bcwe-?502\b|deseriali[sz]`)},
	{"traversal", regexp.MustCompile(`\bcwe-?(22|23|35|36|73|98)\b|path[ _-]?trav|directory[ _-]?trav|\blfi\b|\brfi\b|file[ _-]?inclu`)},
	{"upload", regexp.MustCompile(`\bcwe-?434\b|file[ _-]?upload`)},
	{"redirect", regexp.MustCompile(`\bcwe-?601\b|open[ _-]?redirect`)},
	{"cors", regexp.MustCompile(`\bcwe-?(346|942)\b|\bcors\b`)},
	{"default-creds", regexp.MustCompile(`\bcwe-?(1392|521|798)\b|(default|weak|hard[ _-]?coded)[ _-]?(cred|pass)`)},
	{"authz", regexp.MustCompile(`\bcwe-?(284|285|862|863|269|602)\b|privilege[ _-]?esc|(broken|missing)[ _-]?(access|auth)|unauthori[sz]ed|\bbfla\b|access[ _-]?control`)},
	{"authn", regexp.MustCompile(`\bcwe-?(287|306|384|613)\b|auth(entication)?[ _-]?bypass|session[ _-]?fix`)},
	{"jwt", regexp.MustCompile(`\bcwe-?347\b|\bjwt\b`)},
	{"infoleak", regexp.MustCompile(`\bcwe-?(200|209|532|538|548)\b|info(rmation)?[ _-]?(leak|disc|expo)|sensitive[ _-]?(data|info)|data[ _-]?expos|directory[ _-]?list`)},
	{"rate-limit", regexp.MustCompile(`\bcwe-?(307|770|799)\b|rate[ _-]?limit|brute[ _-]?force`)},
	{"smuggling", regexp.MustCompile(`\bcwe-?444\b|smuggl|desync`)},
	{"race", regexp.MustCompile(`\bcwe-?362\b|race[ _-]?cond`)},
}

// vulnClassOf normalises the class of a finding; "" when it names none.
func vulnClassOf(vulnClass, name string) string {
	for _, text := range []string{vulnClass, name} {
		text = strings.ToLower(text)
		for _, a := range vulnClassAliases {
			if a.re.MatchString(text) {
				return a.class
			}
		}
	}
	return strings.Join(strings.FieldsFunc(strings.ToLower(vulnClass), func(r rune) bool {
		return r == ' ' || r == '-' || r == '_' || r == '/'
	}), "-")
}

// endpoint is where a finding says the weakness is.
type endpoint struct {
	host, path string
	params     []string // sorted; names only
}

var (
	reFindingURL  = regexp.MustCompile("(?i)\\bhttps?://[^\\s\"'<>`\\\\)\\]}|]+")
	reRequestLine = regexp.MustCompile("(?m)\\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\\s+(/[^\\s\"'<>`]*)")
	reHostHeader  = regexp.MustCompile(`(?im)^\s*Host:\s*([A-Za-z0-9._:-]+)`)
	reIDSegment   = regexp.MustCompile(`^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$`)
	reParamWord   = regexp.MustCompile("(?i)\\b(?:param(?:eter)?|field|argument|header|cookie)s?\\b[ `'\"“:]*([A-Za-z_][\\w.\\[\\]-]{0,40})|[`'\"“]([A-Za-z_][\\w.\\[\\]-]{0,40})[`'\"”]\\s+(?:param(?:eter)?|field|argument|header|cookie)\\b")
)

// findingEndpoints reads the endpoints a finding names. fallbackHost is used for
// request lines without a host (the host of its asset).
func findingEndpoints(text, fallbackHost string) []endpoint {
	seen := map[string]int{}
	var out []endpoint
	add := func(host, rawPath, rawQuery string) {
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(host, ":443"), ":80"))
		if host == "" {
			return
		}
		e := endpoint{host: host, path: pathTemplate(rawPath)}
		for _, pair := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
			name, _, _ := strings.Cut(pair, "=")
			if name, err := url.QueryUnescape(name); err == nil && name != "" && len(name) <= 64 && !slices.Contains(e.params, strings.ToLower(name)) {
				e.params = append(e.params, strings.ToLower(name))
			}
		}
		key := e.host + e.path
		if i, ok := seen[key]; ok {
			for _, p := range e.params {
				if !slices.Contains(out[i].params, p) {
					out[i].params = append(out[i].params, p)
				}
			}
			return
		}
		if len(out) < 20 {
			seen[key] = len(out)
			out = append(out, e)
		}
	}
	for _, raw := range reFindingURL.FindAllString(text, 100) {
		if u, err := url.Parse(strings.TrimRight(raw, ".,;:!")); err == nil {
			add(u.Host, u.EscapedPath(), u.RawQuery)
		}
	}
	host := fallbackHost
	if m := reHostHeader.FindStringSubmatch(text); m != nil {
		host = m[1]
	}
	for _, m := range reRequestLine.FindAllStringSubmatch(text, 100) {
		p, q, _ := strings.Cut(m[1], "?")
		add(host, p, q)
	}
	for i := range out {
		sort.Strings(out[i].params)
	}
	return out
}

// pathTemplate makes /orders/17 and /orders/18 the same endpoint.
func pathTemplate(p string) string {
	if un, err := url.PathUnescape(p); err == nil {
		p = un
	}
	parts := strings.Split(strings.Trim(strings.ToLower(p), "/"), "/")
	for i, part := range parts {
		if reIDSegment.MatchString(part) {
			parts[i] = "{id}"
		}
	}
	return "/" + strings.Join(parts, "/")
}

// namedParams reads the parameters the prose of a finding names.
func namedParams(text string) []string {
	var out []string
	for _, m := range reParamWord.FindAllStringSubmatchIndex(text, 50) {
		from, to := m[2], m[3]
		if from < 0 {
			from, to = m[4], m[5]
		}
		name := strings.ToLower(text[from:to])
		quoted := from > 0 && strings.IndexByte("`'\"", text[from-1]) >= 0
		if !slices.Contains(out, name) && (quoted || !slices.Contains(paramNoise, name)) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

var paramNoise = []string{"in", "is", "of", "on", "to", "and", "the", "a", "an", "was", "are", "with", "value", "values", "name", "names", "via", "for", "that", "which", "injection", "tampering", "allows", "can"}

// similarityInput is what one finding is compared by.
type similarityInput struct {
	id        int64
	class     string
	name      string
	endpoints []endpoint
	params    []string // named in the prose
	assets    []int64
	nameWords []string
}

func newSimilarityInput(id int64, vulnClass, name, summary, evidence, fallbackHost string, assets []int64) similarityInput {
	vulnClass, name = clip(vulnClass, maxSimilarTitle), clip(name, maxSimilarTitle)
	prose := name + "\n" + clip(summary, maxSimilarSummary)
	in := similarityInput{id: id, class: vulnClassOf(vulnClass, name), name: name, assets: assets,
		endpoints: findingEndpoints(prose+"\n"+clip(evidence, maxSimilarEvidence), fallbackHost), params: namedParams(prose)}
	in.nameWords = titleWords(name)
	if len(in.nameWords) == 0 {
		in.nameWords = titleWords(clip(summary, maxSimilarTitle))
	}
	return in
}

func titleWords(s string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 127)
	}) {
		if len(w) > 2 && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// similarFindings reports whether b looks like a, and why.
func similarFindings(a, b similarityInput) (string, bool) {
	if a.class == "" || a.class != b.class {
		return "", false
	}
	if len(a.params) > 0 && len(b.params) > 0 && !overlap(a.params, b.params) {
		return "", false // the prose names different parameters
	}
	for _, ea := range a.endpoints {
		for _, eb := range b.endpoints {
			if ea.host != eb.host || ea.path != eb.path {
				continue
			}
			pa, pb := append(slices.Clone(ea.params), a.params...), append(slices.Clone(eb.params), b.params...)
			if len(pa) > 0 && len(pb) > 0 && !overlap(pa, pb) {
				continue
			}
			if ea.path == "/" && len(pa) == 0 && jaccard(a.nameWords, b.nameWords) < 0.5 {
				continue // a bare site root says little about where the weakness is
			}
			return fmt.Sprintf("same weakness (%s) on %s%s", a.class, ea.host, ea.path), true
		}
	}
	// Without a common endpoint a shared asset counts only with nearly the same title,
	// and only when neither names an endpoint the other contradicts.
	if (len(a.endpoints) == 0 || len(b.endpoints) == 0) && overlapIDs(a.assets, b.assets) && jaccard(a.nameWords, b.nameWords) >= 0.6 {
		return fmt.Sprintf("same weakness (%s) on the same asset, with a similar title", a.class), true
	}
	return "", false
}

func overlap(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

func overlapIDs(a, b []int64) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

func jaccard(a, b []string) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	common := 0
	for _, x := range a {
		if slices.Contains(b, x) {
			common++
		}
	}
	return float64(common) / float64(len(a)+len(b)-common)
}

// findSimilarTx looks for the earliest finding the new one resembles: among those of
// its task, of its assets, and those that mention a host it names. It is best effort;
// the caller ignores an error, because a finding is never lost to its own warning.
func findSimilarTx(tx *sql.Tx, in RecordFindingInput) (id int64, reason string, err error) {
	host := ""
	if len(in.AssetIDs) > 0 {
		_ = tx.QueryRow(`SELECT COALESCE(NULLIF(domain,''), NULLIF(split_part(split_part(COALESCE(url,''),'://',2),'/',1),''), NULLIF(ip,''), '') FROM assets WHERE id=$1`, in.AssetIDs[0]).Scan(&host)
	}
	mine := newSimilarityInput(0, in.VulnClass, in.Name, in.Summary, in.Evidence, host, in.AssetIDs)
	if mine.class == "" {
		return 0, "", nil
	}
	hosts := []string{}
	for _, e := range mine.endpoints {
		if !slices.Contains(hosts, e.host) && len(hosts) < 3 {
			hosts = append(hosts, e.host)
		}
	}
	if in.AssetIDs == nil {
		in.AssetIDs = []int64{}
	}
	assets, _ := json.Marshal(in.AssetIDs)
	rows, err := tx.Query(`SELECT f.id, left(f.vulnclass,300), left(COALESCE(f.name,''),300), left(f.summary,2048), left(f.evidence,4096), f.asset_ids,
	 COALESCE((SELECT COALESCE(NULLIF(a.domain,''), NULLIF(split_part(split_part(COALESCE(a.url,''),'://',2),'/',1),''), NULLIF(a.ip,''), '')
	           FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id]) ORDER BY a.id LIMIT 1),'')
	FROM findings f
	WHERE COALESCE(f.status,'pending') <> 'duplicate' AND (
	  (f.task_id=NULLIF($1::bigint,0))
	  OR EXISTS(SELECT 1 FROM jsonb_array_elements($2::jsonb) x WHERE f.asset_ids @> jsonb_build_array(x))
	  OR EXISTS(SELECT 1 FROM unnest($3::text[]) h WHERE strpos(lower(left(f.name,300)||' '||left(f.summary,2048)||' '||left(f.evidence,4096)), h) > 0))
	ORDER BY f.id DESC LIMIT $4`, in.TaskID, string(assets), hosts, maxSimilarCandidates)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var fid int64
		var class, name, summary, evidence, rawAssets, fhost string
		if err := rows.Scan(&fid, &class, &name, &summary, &evidence, &rawAssets, &fhost); err != nil {
			return 0, "", err
		}
		var ids []int64
		_ = json.Unmarshal([]byte(rawAssets), &ids)
		// Most candidates are of another class: that is settled before the text is read.
		if vulnClassOf(class, name) != mine.class {
			continue
		}
		if why, ok := similarFindings(newSimilarityInput(fid, class, name, summary, evidence, fhost, ids), mine); ok {
			id, reason = fid, why // rows run newest first: the last match is the original
		}
	}
	return id, reason, rows.Err()
}
