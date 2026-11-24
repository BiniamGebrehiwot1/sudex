"use client";

import * as React from "react";

import { toast } from "sonner";

import { desktopAlertsOn, setDesktopAlerts } from "@/components/approval-alerts";
import { ClockIcon } from "@/components/icons";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// ApprovalSettingsCard: how long a call waits for a decision, and how this browser is told.
export function ApprovalSettingsCard() {
  const [stored, setStored] = React.useState<number | null>(null);
  const [minutes, setMinutes] = React.useState("15");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [desktop, setDesktop] = React.useState(false);

  React.useEffect(() => {
    setDesktop(desktopAlertsOn());
    api
      .settings()
      .then((s) => {
        const m = s.approval_wait_minutes ?? 15;
        setStored(m);
        setMinutes(String(m));
      })
      .catch((e) => setError((e as Error).message));
  }, []);

  const value = Number(minutes);
  const valid = Number.isInteger(value) && value >= 1 && value <= 240;

  async function save() {
    setBusy(true);
    setError("");
    try {
      const s = await api.setSettings({ approval_wait_minutes: value });
      setStored(s.approval_wait_minutes ?? value);
      toast.success(t("Saved"));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function toggleDesktop(on: boolean) {
    const now = await setDesktopAlerts(on);
    setDesktop(now);
    if (on && !now) toast.error(t("Your browser does not allow notifications from this page. Allow them in its settings and try again."));
  }

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ClockIcon className="size-4" /> {t("Approvals")}
        </CardTitle>
        <CardDescription>
          {t(
            "How long a call waits for your decision. The wait is not counted against the agent's time. Without an answer the call stays blocked, unless a rule of yours says otherwise. A request to contact a host stays open after that; the planner waits at most 5 minutes.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <Label htmlFor="approval-wait">{t("Wait (minutes)")}</Label>
          <Input
            id="approval-wait"
            type="number"
            min={1}
            max={240}
            className="h-8 w-24 text-sm"
            value={minutes}
            onChange={(e) => setMinutes(e.target.value)}
            disabled={stored === null || busy}
          />
          <Button type="submit" size="sm" variant="outline" disabled={stored === null || busy || !valid || value === stored}>
            {t("Save")}
          </Button>
        </form>
        <div className="flex items-center justify-between gap-4">
          <div className="grid gap-1">
            <Label htmlFor="desktop-alerts">{t("Desktop notifications in this browser")}</Label>
            <p className="text-muted-foreground text-xs">
              {t("Shown while sudex is open in a background tab. For alerts elsewhere, add a channel under Notifications.")}
            </p>
          </div>
          <Switch id="desktop-alerts" checked={desktop} onCheckedChange={(on) => void toggleDesktop(on)} />
        </div>
        {error && <p className="text-destructive text-xs">{error}</p>}
      </CardContent>
    </Card>
  );
}
