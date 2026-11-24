"use client";

import * as React from "react";

import { toast } from "sonner";

import { RotateCcwIcon } from "@/components/icons";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { SecondCheck, Severity } from "@/lib/types";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

// SecondCheckCard configures the automatic second check of new findings.
export function SecondCheckCard() {
  const [state, setState] = React.useState<SecondCheck | null>(null);
  const [limit, setLimit] = React.useState("10");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    api
      .secondCheck()
      .then((s) => {
        setState(s);
        setLimit(String(s.daily_limit));
      })
      .catch((e) => setError((e as Error).message));
  }, []);

  async function save(next: Partial<Pick<SecondCheck, "enabled" | "severities" | "daily_limit">>) {
    if (!state) return;
    setBusy(true);
    setError("");
    try {
      const saved = await api.setSecondCheck({
        enabled: next.enabled ?? state.enabled,
        severities: next.severities ?? state.severities,
        daily_limit: next.daily_limit ?? state.daily_limit,
      });
      setState(saved);
      setLimit(String(saved.daily_limit));
      toast.success(t("Saved"));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <RotateCcwIcon className="size-4" /> {t("Second check of new findings")}
        </CardTitle>
        <CardDescription>
          {t(
            "A separate session tries to reproduce each serious new finding and looks for a harmless explanation first. It uses your model and contacts the target again, within the task's scope. Findings reported before you turn it on are not checked.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="second-check">{state?.enabled ? t("On") : t("Off")}</Label>
          <Switch
            id="second-check"
            checked={state?.enabled ?? false}
            disabled={!state || busy}
            onCheckedChange={(enabled) => void save({ enabled })}
          />
        </div>
        <fieldset className="flex flex-wrap items-center gap-4" disabled={!state || busy}>
          <legend className="mb-2 text-muted-foreground text-xs">{t("Severities to check")}</legend>
          {SEVERITIES.map((s) => (
            <label key={s} htmlFor={`second-check-${s}`} className="flex items-center gap-2 text-sm">
              <Checkbox
                id={`second-check-${s}`}
                checked={state?.severities.includes(s) ?? false}
                onCheckedChange={(on) => {
                  const severities = SEVERITIES.filter((x) =>
                    x === s ? on === true : (state?.severities.includes(x) ?? false),
                  );
                  if (severities.length > 0) void save({ severities });
                  else setError(t("Choose at least one severity"));
                }}
              />
              {statusMeta("severity", s).label}
            </label>
          ))}
        </fieldset>
        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void save({ daily_limit: Number(limit) });
          }}
        >
          <Label htmlFor="second-check-limit">{t("At most per day")}</Label>
          <Input
            id="second-check-limit"
            type="number"
            min={1}
            max={200}
            className="h-8 w-20 text-sm"
            value={limit}
            onChange={(e) => setLimit(e.target.value)}
            disabled={!state || busy}
          />
          <Button
            type="submit"
            size="sm"
            variant="outline"
            disabled={!state || busy || Number(limit) === state.daily_limit || !(Number(limit) >= 1 && Number(limit) <= 200)}
          >
            {t("Save")}
          </Button>
          {state && (
            <span className="text-muted-foreground text-xs">
              {t("{today} today, {running} running", { today: state.today, running: state.running })}
            </span>
          )}
        </form>
        {state?.enabled && state.unavailable && (
          <p className="text-muted-foreground text-xs">{t("Waiting: {reason}", { reason: state.unavailable })}</p>
        )}
        {error && <p className="text-destructive text-xs">{error}</p>}
      </CardContent>
    </Card>
  );
}
