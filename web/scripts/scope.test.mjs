import assert from "node:assert/strict";
import { test } from "node:test";

import { parseScope, parseScopeLine, splitScope } from "../src/lib/scope.mjs";

const got = (line) => {
  const r = parseScopeLine(line);
  return r && `${r.kind} ${r.pattern}`;
};

test("scope entries", () => {
  for (const [line, want] of [
    ["app.example.com", "exact_domain app.example.com"],
    [" App.Example.com. ", "exact_domain app.example.com"],
    ["bücher.example", "exact_domain bücher.example"],
    ["dc01", "exact_domain dc01"],
    ["*.example.com", "fuzzy_domain .example.com"],
    ["*.Example.co.uk.", "fuzzy_domain .example.co.uk"],
    ["203.0.113.7", "exact_ip 203.0.113.7"],
    ["203.0.113.7:8443", "exact_ip 203.0.113.7"],
    ["203.0.113.0/24", "cidr 203.0.113.0/24"],
    ["2001:DB8::1", "exact_ip 2001:db8::1"],
    ["[2001:db8::1]:443", "exact_ip 2001:db8::1"],
    ["2001:db8::/32", "cidr 2001:db8::/32"],
    ["::ffff:203.0.113.7", "exact_ip ::ffff:203.0.113.7"],
    ["https://user:pw@app.example.com:8443/a?b#c", "exact_domain app.example.com"],
    ["https://203.0.113.7/24", "exact_ip 203.0.113.7"],
    ["app.example.com/login", "exact_domain app.example.com"],
    ["app.example.com:8443", "exact_domain app.example.com"],
  ])
    assert.equal(got(line), want, line);
});

test("entries that would be too wide, or name nothing", () => {
  for (const line of [
    "*", "*.com", "*.", "*example.com", "a.*.com", "203.0.113", "203.0.113.256", "203.0.113.0/33", "1", "0", "2001:db8::/129",
    "1::2::3", "example..com", "-a.example.com", "exa mple.com", "https://", "[::1", "a.123",
  ])
    assert.equal(got(line), null, line);
});

test("the whole field", () => {
  const { rules, invalid } = parseScope("# client A\napp.example.com, *.example.com\n\nAPP.example.com\nnot a host\n10.0.0.0/8");
  assert.deepEqual(rules.map((r) => r.pattern), ["app.example.com", ".example.com", "10.0.0.0/8"]);
  assert.ok(rules.every((r) => r.action === "allow" && r.enabled));
  assert.deepEqual(invalid, ["not a host"]);
});

test("rules round-trip, and what the field cannot show stays in the editor", () => {
  const { rules } = parseScope("app.example.com\n*.example.com\n10.0.0.0/8\n2001:db8::1");
  const rest = [
    { action: "block", kind: "exact_domain", pattern: "x.example.com", note: "", enabled: true },
    { action: "allow", kind: "fuzzy_domain", pattern: "example.com", note: "", enabled: true },
    { action: "allow", kind: "exact_url", pattern: "https://a/", note: "", enabled: true },
    { action: "allow", kind: "exact_domain", pattern: "a.example.com", note: "kept", enabled: true },
    { action: "allow", kind: "exact_domain", pattern: "b.example.com", note: "", enabled: false },
  ];
  const split = splitScope([...rules, ...rest]);
  assert.deepEqual(parseScope(split.text).rules, rules);
  assert.deepEqual(split.rest, rest);
});
