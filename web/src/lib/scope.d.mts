import type { AssetInterceptRuleInput } from "./types";

export function parseScopeLine(line: string): AssetInterceptRuleInput | null;
export function parseScope(text: string): { rules: AssetInterceptRuleInput[]; invalid: string[] };
export function scopeLine(rule: AssetInterceptRuleInput): string | null;
export function splitScope(rules: AssetInterceptRuleInput[]): { text: string; rest: AssetInterceptRuleInput[] };
