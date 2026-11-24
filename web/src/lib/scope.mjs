// The authorised scope as an operator types it, one entry per line, and the allow
// rules it stands for (see intercept/target_allow.go for what each rule covers):
//
//   app.example.com      that host only
//   *.example.com        every host below example.com, not example.com itself
//   203.0.113.7          an address
//   203.0.113.0/24       a range
//   https://host/path    the host; scheme, port and path are dropped
//
// Plain JavaScript so that `node --test` runs it without a build.

const LABEL = /^[\p{L}\p{N}_](?:[\p{L}\p{N}_-]{0,61}[\p{L}\p{N}_])?$/u;

function ipv4(s) {
  const parts = s.split(".");
  return parts.length === 4 && parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
}

function ipv6(s) {
  if (!/^[0-9a-f:.]+$/i.test(s) || (s.match(/::/g) ?? []).length > 1 || /:::/.test(s)) return false;
  let text = s;
  const tail = text.slice(text.lastIndexOf(":") + 1);
  if (tail.includes(".")) {
    if (!ipv4(tail)) return false;
    text = `${text.slice(0, text.lastIndexOf(":") + 1)}0:0`;
  }
  const [head, rest] = text.split("::");
  const groups = (part) => (part ? part.split(":") : []);
  const all = [...groups(head), ...groups(rest)];
  if (!all.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false;
  return rest === undefined ? all.length === 8 : all.length < 8;
}

function hostname(s) {
  const name = s.replace(/\.$/, "");
  const labels = name.split(".");
  // A last label of digits only is a mistyped address, not a name.
  return (
    name.length <= 253 && labels.every((l) => LABEL.test(l)) && (labels.length === 1 || !/^\d+$/.test(labels.at(-1)))
  );
}

const rule = (kind, pattern) => ({ action: "allow", kind, pattern, note: "", enabled: true });

// parseScopeLine returns the rule of one entry, or null when it names no target.
export function parseScopeLine(line) {
  let text = line.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    text = text.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[/?#]/)[0];
    text = text.slice(text.lastIndexOf("@") + 1);
  } else if (text.includes("/")) {
    const [addr, bits] = text.split("/");
    if (/^\d{1,3}$/.test(bits ?? "") && text.split("/").length === 2) {
      if (ipv4(addr) && Number(bits) <= 32) return rule("cidr", text);
      if (ipv6(addr) && Number(bits) <= 128) return rule("cidr", text.toLowerCase());
      if (ipv4(addr) || ipv6(addr)) return null;
    }
    text = addr;
  }
  if (text.startsWith("[")) {
    const end = text.indexOf("]");
    const addr = text.slice(1, end);
    return end > 0 && /^(:\d{1,5})?$/.test(text.slice(end + 1)) && ipv6(addr)
      ? rule("exact_ip", addr.toLowerCase())
      : null;
  }
  if (ipv6(text)) return rule("exact_ip", text.toLowerCase());
  text = text.replace(/:\d{1,5}$/, "").toLowerCase();
  if (ipv4(text)) return rule("exact_ip", text);
  if (text.startsWith("*.")) {
    const base = text.slice(2);
    // "*.com" would put a whole top-level domain in scope.
    return base.includes(".") && hostname(base) ? rule("fuzzy_domain", `.${base.replace(/\.$/, "")}`) : null;
  }
  // One label is a name on an internal network (dc01). Anything else single is a typo.
  if (!hostname(text) || ipv4Like(text)) return null;
  return rule("exact_domain", text.replace(/\.$/, ""));
}

function ipv4Like(s) {
  return /^[\d.]+$/.test(s);
}

// parseScope reads the whole field. Blank lines and lines starting with # are skipped.
export function parseScope(text) {
  const rules = [];
  const invalid = [];
  const seen = new Set();
  for (const raw of text.split(/[\n,]+/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const parsed = parseScopeLine(line);
    if (!parsed) {
      invalid.push(line);
      continue;
    }
    const key = `${parsed.kind} ${parsed.pattern}`;
    if (!seen.has(key)) rules.push(parsed);
    seen.add(key);
  }
  return { rules, invalid };
}

// scopeLine is the entry that stands for a rule, or null when the rule has none (a
// block rule, a URL rule, a disabled rule): those stay in the rules editor.
export function scopeLine(r) {
  if (r.action !== "allow" || r.enabled === false || r.note) return null;
  const line = r.kind === "fuzzy_domain" && r.pattern.startsWith(".") ? `*${r.pattern}` : r.pattern;
  if (r.kind === "fuzzy_domain" && !r.pattern.startsWith(".")) return null;
  const parsed = parseScopeLine(line);
  return parsed && parsed.kind === r.kind && parsed.pattern === r.pattern ? line : null;
}

// splitScope separates rules into scope text and the ones only the editor can show.
export function splitScope(rules) {
  const lines = [];
  const rest = [];
  for (const r of rules) {
    const line = scopeLine(r);
    if (line === null) rest.push(r);
    else lines.push(line);
  }
  return { text: lines.join("\n"), rest };
}
