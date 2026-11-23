// Centralised status → color/label semantics, reused across the whole app.
// Spec §8.3: intent / coverage / task / severity each have a consistent color set.

import { t } from "@/i18n";

export type Tone = "neutral" | "blue" | "green" | "amber" | "red" | "rose" | "violet" | "slate";

// Carbon tag tokens, for controls that need a filled chip (status select triggers etc.).
// Read-only statuses use a ShapeIndicator instead, see indicatorKind.
export const toneClasses: Record<Tone, string> = {
  neutral: "bg-tag-gray text-tag-gray-foreground border-transparent",
  blue: "bg-(--tag-blue) text-(--tag-blue-foreground) border-transparent",
  green: "bg-(--tag-green) text-(--tag-green-foreground) border-transparent",
  amber: "bg-(--tag-orange) text-(--tag-orange-foreground) border-transparent",
  red: "bg-(--tag-red) text-(--tag-red-foreground) border-transparent",
  // rose is used for "Critical": a solid high-emphasis fill clearly above the soft red of "High".
  rose: "bg-danger text-(--danger-foreground) border-transparent",
  violet: "bg-(--tag-purple) text-(--tag-purple-foreground) border-transparent",
  slate: "bg-tag-gray text-tag-gray-foreground border-transparent",
};

export const toneDot: Record<Tone, string> = {
  neutral: "bg-status-gray",
  blue: "bg-status-blue",
  green: "bg-status-green",
  amber: "bg-status-orange",
  red: "bg-status-red",
  rose: "bg-white",
  violet: "bg-status-purple",
  slate: "bg-status-gray",
};

// Carbon ShapeIndicator kinds: shape and color together carry the status, so it never
// depends on color alone.
export type IndicatorKind =
  | "failed"
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "cautious"
  | "undefined"
  | "stable"
  | "informative"
  | "incomplete"
  | "draft";

const toneIndicator: Record<Tone, IndicatorKind> = {
  neutral: "draft",
  blue: "incomplete",
  green: "stable",
  amber: "cautious",
  red: "failed",
  rose: "critical",
  violet: "undefined",
  slate: "draft",
};

interface StatusMeta {
  label: string;
  tone: Tone;
}

const intent: Record<string, StatusMeta> = {
  open: { label: t("Open"), tone: "slate" },
  running: { label: t("Running"), tone: "blue" },
  paused: { label: t("Paused"), tone: "amber" },
  done: { label: t("Completed"), tone: "green" },
  // blocked = model/API/network failures exhausted the retries; this intent barely explored anything (not an interception).
  blocked: { label: t("Error"), tone: "red" },
  // exhausted = the step/time budget cut the run short midway, only partial results written back (not "direction exhausted").
  exhausted: { label: t("Budget exhausted"), tone: "violet" },
  // stopped = legacy soft-deleted state (kept for historical data).
  stopped: { label: t("Stopped"), tone: "slate" },
  // deleted = the user soft-deleted this intent (nodes and lineage kept; see delete_reason for the reason).
  deleted: { label: t("Deleted"), tone: "slate" },
};

const task: Record<string, StatusMeta> = {
  created: { label: t("Created"), tone: "slate" },
  queued: { label: t("Queued"), tone: "amber" },
  running: { label: t("Running"), tone: "blue" },
  paused: { label: t("Paused"), tone: "amber" },
  done: { label: t("Completed"), tone: "green" },
  failed: { label: t("Failed"), tone: "red" },
  timeout: { label: t("Timed out"), tone: "amber" },
};

const severity: Record<string, StatusMeta> = {
  critical: { label: t("Critical"), tone: "rose" },
  high: { label: t("High"), tone: "red" },
  medium: { label: t("Medium"), tone: "amber" },
  low: { label: t("Low"), tone: "slate" },
};

const finding: Record<string, StatusMeta> = {
  pending: { label: t("Pending"), tone: "amber" },
  in_progress: { label: t("In progress"), tone: "blue" },
  confirmed: { label: t("Confirmed"), tone: "red" },
  resolved: { label: t("Resolved"), tone: "green" },
  fixed: { label: t("Fixed"), tone: "green" },
  false_positive: { label: t("False positive"), tone: "slate" },
  ignored: { label: t("Ignored"), tone: "neutral" },
  duplicate: { label: t("Duplicate"), tone: "neutral" },
  risk_accepted: { label: t("Risk accepted"), tone: "violet" },
};

const engine: Record<string, StatusMeta> = {
  exploring: { label: t("Exploring"), tone: "blue" },
  paused: { label: t("Paused"), tone: "amber" },
  stalled: { label: t("Stalled"), tone: "red" },
  idle: { label: t("Idle"), tone: "neutral" },
};

const goal: Record<string, StatusMeta> = {
  open: { label: t("In progress"), tone: "blue" },
  met: { label: t("Met"), tone: "green" },
  abandoned: { label: t("Abandoned"), tone: "slate" },
};

const audit: Record<string, StatusMeta> = {
  allow: { label: t("Allow"), tone: "green" },
  block: { label: t("Block"), tone: "red" },
};

const node: Record<string, StatusMeta> = {
  observed: { label: t("Observed"), tone: "slate" },
  confirmed: { label: t("Confirmed"), tone: "green" },
  tombstoned: { label: t("Tombstoned"), tone: "neutral" },
};

// Notification delivery states. sending uses blue rather than amber: it is not "a problem"
// but "claimed and sending now", which must stay distinguishable from pending's waiting.
const delivery: Record<string, StatusMeta> = {
  pending: { label: t("Pending"), tone: "amber" },
  sending: { label: t("Sending"), tone: "blue" },
  sent: { label: t("Sent"), tone: "green" },
  failed: { label: t("Failed"), tone: "red" },
  skipped: { label: t("Skipped"), tone: "neutral" },
};

const maps = {
  intent,
  task,
  severity,
  finding,
  engine,
  goal,
  audit,
  node,
  delivery,
} as const;

export type StatusDomain = keyof typeof maps;

export function statusMeta(domain: StatusDomain, key: string): StatusMeta {
  return maps[domain][key] ?? { label: t(key), tone: "neutral" };
}

export function indicatorKind(domain: StatusDomain, key: string): IndicatorKind {
  if (domain === "severity" && (key === "critical" || key === "high" || key === "medium" || key === "low")) {
    return key;
  }
  return toneIndicator[statusMeta(domain, key).tone];
}
