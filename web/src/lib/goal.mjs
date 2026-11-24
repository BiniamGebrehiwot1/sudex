// The goal rule of the server (server/goal_gate.go), checked while the operator types.
// server/testdata/goal_gate_cases.json holds both copies to the same answers.

export const GOAL_MIN = 80;
export const GOAL_MIN_SCOPED = 20;

const TARGETS = [
  /\bhttps?:\/\/\S+/i,
  /\b[a-z0-9][a-z0-9-]{1,61}\.[a-z]{2,}(:[0-9]+)?(\/\S*)?\b/i,
  /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?\b/,
  /\blocalhost:[0-9]+\b/i,
  /(^|\s)\/[a-z0-9_-]+(\/[a-z0-9_.-]+)+/i,
];

// checkGoal reports what the goal still needs. scoped: the task has an authorised scope,
// which names the targets.
export function checkGoal(goal, scoped) {
  const text = goal.trim();
  const length = [...text].length;
  const min = scoped ? GOAL_MIN_SCOPED : GOAL_MIN;
  if (text.includes("[targetless]")) return { ok: true, length, min: 0, long: true, target: true };
  const long = length >= min;
  const target = scoped || TARGETS.some((re) => re.test(text));
  return { ok: long && target, length, min, long, target };
}

// GOAL_PRESETS are starting points; the operator edits them. They name no target, so a
// scope (or a target typed into the goal) is still needed.
export const GOAL_PRESETS = [
  {
    id: "web",
    label: "Website",
    goal: "Test the web application for weaknesses an outside attacker could use: injection, broken access control, authentication and session flaws, and exposed data. Success: each reported weakness is reproduced with the captured request and response. Do not change or delete data.",
  },
  {
    id: "api",
    label: "API",
    goal: "Test the API for broken object and function level authorization, injection, mass assignment, weak token handling and excessive data exposure. Success: each reported weakness is reproduced with the captured request and response. Do not change or delete data.",
  },
  {
    id: "recon",
    label: "External overview",
    goal: "Map what is reachable from the internet: hosts, open services, versions, login pages and exposed files. Report misconfigurations and known weaknesses with the output that shows them. Do not attempt to break in.",
  },
  {
    id: "network",
    label: "Internal network",
    goal: "Find ways an attacker inside the network could gain access: weak or default credentials, unpatched services, open shares and insecure configuration. Success: each reported weakness is shown with the command output that proves it. Do not disrupt any service.",
  },
];
