import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { GOAL_PRESETS, checkGoal } from "../src/lib/goal.mjs";

const cases = JSON.parse(readFileSync(new URL("../../server/testdata/goal_gate_cases.json", import.meta.url), "utf8"));

test("the same answers as the server", () => {
  assert.ok(cases.length >= 15);
  for (const c of cases) {
    const got = checkGoal(c.goal, c.scoped);
    assert.equal(got.ok, c.ok, c.name);
    if (c.reason === "short") assert.equal(got.long, false, c.name);
    if (c.reason === "target") assert.deepEqual([got.long, got.target], [true, false], c.name);
  }
});

test("presets are complete goals for a task with a scope", () => {
  for (const p of GOAL_PRESETS) {
    assert.equal(checkGoal(p.goal, true).ok, true, p.id);
    assert.equal(checkGoal(p.goal, false).target, false, `${p.id} must not smuggle in a target`);
  }
});
