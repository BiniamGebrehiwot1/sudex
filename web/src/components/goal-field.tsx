"use client";

import * as React from "react";

import { CheckIcon } from "@/components/icons";
import { Button } from "@/components/ui/button";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { GOAL_PRESETS, checkGoal } from "@/lib/goal.mjs";
import { cn } from "@/lib/utils";

const PRESET_LABELS: Record<string, string> = {
  web: t("Website"),
  api: "API",
  recon: t("External overview"),
  network: t("Internal network"),
};

function Requirement({ met, children }: { met: boolean; children: React.ReactNode }) {
  return (
    <li className={cn("flex items-center gap-1.5", met ? "text-foreground" : "text-muted-foreground")}>
      {met ? (
        <CheckIcon className="size-3.5 text-support-success" />
      ) : (
        <span aria-hidden="true" className="inline-block size-2 translate-x-0.5 rounded-full border border-current" />
      )}
      <span className={met ? "" : "ml-1"}>{children}</span>
      <span className="sr-only">{met ? t("done") : t("missing")}</span>
    </li>
  );
}

// applyPreset never discards what the operator wrote: an untouched preset is replaced,
// anything else is kept below the new one.
function applyPreset(current: string, preset: string): string {
  const text = current.trim();
  if (!text || GOAL_PRESETS.some((p) => p.goal === text)) return preset;
  return text.includes(preset) ? current : `${preset}\n\n${text}`;
}

// GoalField is the goal of a new task: starting points, and what the goal still needs,
// said while typing instead of after the server refuses it.
export function GoalField({
  value,
  onChange,
  scoped,
}: {
  value: string;
  onChange: (v: string) => void;
  scoped: boolean;
}) {
  const check = checkGoal(value, scoped);
  return (
    <Field>
      <FieldLabel htmlFor="goal">{t("Goal")}</FieldLabel>
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-muted-foreground text-xs">{t("Start from:")}</span>
        {GOAL_PRESETS.map((p) => (
          <Button key={p.id} type="button" size="sm" variant="outline" onClick={() => onChange(applyPreset(value, p.goal))}>
            {PRESET_LABELS[p.id] ?? p.label}
          </Button>
        ))}
      </div>
      <Textarea
        id="goal"
        className="min-h-32"
        placeholder={t("What to achieve, e.g. gain admin panel access or server privileges")}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-describedby="goal-needs"
      />
      <ul id="goal-needs" className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
        <Requirement met={check.long}>
          {check.min > 0
            ? t("At least {min} characters ({count} so far)", { min: check.min, count: check.length })
            : t("Long enough")}
        </Requirement>
        <Requirement met={check.target}>
          {scoped ? t("Target: from the scope") : t("Names a target (or fill in the scope above)")}
        </Requirement>
      </ul>
      <FieldDescription>{t("Say what to achieve, what counts as success, and what not to do.")}</FieldDescription>
    </Field>
  );
}
