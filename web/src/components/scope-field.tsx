"use client";

import * as React from "react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { parseScope } from "@/lib/scope.mjs";

// ScopeField is the scope part of the create-task form: what the task is authorised to
// test, and whether anything outside it needs a human approval first.
export function ScopeField({
  text,
  onTextChange,
  gate,
  onGateChange,
}: {
  text: string;
  onTextChange: (v: string) => void;
  gate: boolean;
  onGateChange: (v: boolean) => void;
}) {
  const { rules, invalid } = React.useMemo(() => parseScope(text), [text]);
  return (
    <div className="grid gap-4 border bg-muted/30 p-4">
      <Field data-invalid={invalid.length > 0}>
        <FieldLabel htmlFor="task-scope">{t("Authorised scope")}</FieldLabel>
        <Textarea
          id="task-scope"
          className="min-h-24 font-mono"
          placeholder={"app.example.com\n*.example.com\n203.0.113.0/24"}
          value={text}
          onChange={(e) => onTextChange(e.target.value)}
          aria-invalid={invalid.length > 0}
          aria-describedby="task-scope-help"
        />
        <FieldDescription id="task-scope-help">
          {t(
            "One target per line. app.example.com is that host only; *.example.com is every host below it. Addresses, ranges and URLs work too; ports and paths are ignored. Assets outside the scope are not recorded.",
          )}
        </FieldDescription>
        {invalid.length > 0 && (
          <FieldError>{t("Not a valid target: {lines}", { lines: invalid.slice(0, 3).join(", ") })}</FieldError>
        )}
      </Field>
      <Field orientation="horizontal">
        <Switch id="task-target-gate" checked={gate} onCheckedChange={onGateChange} aria-describedby="task-gate-help" />
        <div className="grid gap-1">
          <FieldLabel htmlFor="task-target-gate">{t("Ask before contacting anything outside the scope")}</FieldLabel>
          <FieldDescription id="task-gate-help">
            {t("The call is held and you get an approval request with the host and its addresses. No answer means it stays blocked.")}
          </FieldDescription>
        </div>
      </Field>
      {gate && rules.length === 0 && invalid.length === 0 && (
        <p className="text-muted-foreground text-xs">
          {t("With no scope, you are asked once for every host the agents want to reach.")}
        </p>
      )}
      {!gate && (
        <Alert variant="destructive">
          <AlertTitle>{t("Agents can contact any host")}</AlertTitle>
          <AlertDescription>
            {t("Turn this off only for an isolated lab. Tasks started by this one run without the check as well.")}
          </AlertDescription>
        </Alert>
      )}
    </div>
  );
}
