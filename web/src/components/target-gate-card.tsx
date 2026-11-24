"use client";

import * as React from "react";

import { toast } from "sonner";

import { ChevronDownIcon, PlusIcon, ShieldCheckIcon, Trash2Icon } from "@/components/icons";
import { ASSET_INTERCEPT_KIND_OPTIONS } from "@/components/asset-intercept-rules-editor";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { parseScopeLine, scopeLine } from "@/lib/scope.mjs";
import type { AssetInterceptRule, TargetPin } from "@/lib/types";

function ruleText(r: AssetInterceptRule): string {
  return scopeLine({ action: "allow", kind: r.kind, pattern: r.pattern, note: "", enabled: true }) ?? r.pattern;
}

function kindLabel(r: AssetInterceptRule): string {
  return ASSET_INTERCEPT_KIND_OPTIONS.find((o) => o.value === r.kind)?.label ?? r.kind;
}

// Kinds the gate cannot use as scope: they restrict which assets are recorded only.
const NOT_SCOPE = new Set<AssetInterceptRule["kind"]>(["fuzzy_ip", "exact_url", "fuzzy_url"]);

// TargetGateCard shows and edits what a task may reach: the gate itself, the scope and
// block rules, and the hosts a human approved along the way.
export function TargetGateCard({
  taskId,
  gate,
  onGate,
  allRules,
}: {
  taskId: string;
  gate: boolean;
  onGate: (v: boolean) => void;
  // The editor of every rule, shown on demand; it reloads when revision changes.
  allRules: (revision: number, onChanged: () => void) => React.ReactNode;
}) {
  const [rules, setRules] = React.useState<AssetInterceptRule[]>([]);
  const [pins, setPins] = React.useState<TargetPin[]>([]);
  const [entry, setEntry] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [confirmOff, setConfirmOff] = React.useState(false);
  const [revision, setRevision] = React.useState(0);

  const load = React.useCallback(async () => {
    try {
      const [nextRules, nextPins] = await Promise.all([api.taskInterceptRules(taskId), api.taskTargetPins(taskId)]);
      setRules(nextRules);
      setPins(nextPins.filter((p) => p.status === "active"));
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function run(action: () => Promise<unknown>) {
    setBusy(true);
    try {
      await action();
      await load();
      setRevision((n) => n + 1);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function setGate(on: boolean) {
    void run(async () => {
      const task = await api.updateTask(taskId, { target_gate: on });
      onGate(task.target_gate ?? on);
    });
  }

  function add(action: "allow" | "block") {
    const rule = parseScopeLine(entry);
    if (!rule) {
      setError(t("Not a valid target: {lines}", { lines: entry.trim() }));
      return;
    }
    void run(async () => {
      await api.createTaskInterceptRule(taskId, { ...rule, action });
      setEntry("");
    });
  }

  const allow = rules.filter((r) => r.action === "allow");
  const block = rules.filter((r) => r.action !== "allow");
  const list = (items: AssetInterceptRule[], removeLabel: (rule: string) => string) => (
    <ul className="flex flex-col gap-1.5">
      {items.map((r) => (
        <li key={r.id} className="flex items-center gap-2 border px-2.5 py-1.5 text-sm">
          <Switch
            size="sm"
            checked={r.enabled}
            disabled={busy}
            aria-label={t("Rule active: {rule}", { rule: r.pattern })}
            onCheckedChange={(on) => void run(() => api.toggleTaskInterceptRule(taskId, r.id, on))}
          />
          <span className="min-w-0 flex-1 truncate font-mono text-xs" title={r.note || undefined}>
            {ruleText(r)}
          </span>
          {r.action === "allow" && NOT_SCOPE.has(r.kind) && <Badge variant="outline">{t("Recording only")}</Badge>}
          <span className="shrink-0 text-muted-foreground text-xs">{kindLabel(r)}</span>
          <Button
            size="icon-xs"
            variant="ghost"
            disabled={busy}
            aria-label={removeLabel(r.pattern)}
            onClick={() => void run(() => api.deleteTaskInterceptRule(taskId, r.id))}
          >
            <Trash2Icon className="text-destructive" />
          </Button>
        </li>
      ))}
    </ul>
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-support-success" /> {t("Authorised scope")}
          <Badge variant={gate ? "default" : "destructive"}>
            {gate ? t("Outside the scope: ask first") : t("Not enforced")}
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-5">
        <div className="flex items-start gap-3">
          <Switch
            id="target-gate"
            checked={gate}
            disabled={busy}
            onCheckedChange={(on) => (on ? setGate(true) : setConfirmOff(true))}
          />
          <div className="grid gap-1">
            <Label htmlFor="target-gate">{t("Ask before contacting anything outside the scope")}</Label>
            <p className="text-muted-foreground text-xs">
              {t(
                "Checks the hosts a call names. It cannot see a host that a script builds while it runs, so it does not replace a firewall around the server.",
              )}
            </p>
          </div>
        </div>

        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            add("allow");
          }}
        >
          <Input
            className="h-8 w-64 font-mono text-sm"
            placeholder="*.example.com"
            aria-label={t("Target to add")}
            value={entry}
            onChange={(e) => setEntry(e.target.value)}
            disabled={busy}
          />
          <Button type="submit" size="sm" variant="outline" disabled={busy || !entry.trim()}>
            <PlusIcon /> {t("Add to scope")}
          </Button>
          <Button type="button" size="sm" variant="ghost" disabled={busy || !entry.trim()} onClick={() => add("block")}>
            {t("Always block")}
          </Button>
          {error && <span className="text-destructive text-xs">{error}</span>}
        </form>

        <section className="flex flex-col gap-2">
          <h3 className="font-medium text-sm">{t("In scope")}</h3>
          {allow.length > 0 ? (
            list(allow, (rule) => t("Remove from scope: {rule}", { rule }))
          ) : (
            <p className="text-muted-foreground text-sm">
              {t("With no scope, you are asked once for every host the agents want to reach.")}
            </p>
          )}
        </section>
        {block.length > 0 && (
          <section className="flex flex-col gap-2">
            <h3 className="font-medium text-sm">{t("Always blocked")}</h3>
            {list(block, (rule) => t("Remove block: {rule}", { rule }))}
          </section>
        )}
        <section className="flex flex-col gap-2">
          <h3 className="font-medium text-sm">{t("Approved outside the scope")}</h3>
          {pins.length > 0 ? (
            <ul className="flex flex-col gap-1.5">
              {pins.map((p) => (
                <li key={p.id} className="flex flex-wrap items-center gap-2 border px-2.5 py-1.5 text-sm">
                  <span className="min-w-0 truncate font-mono text-xs">
                    {p.host}
                    {p.port ? `:${p.port}` : ""}
                  </span>
                  <span className="min-w-0 flex-1 truncate text-muted-foreground text-xs">
                    {p.name_only_effective
                      ? t("by name (an egress proxy chooses the address)")
                      : (p.pinned_ips ?? []).join(", ")}
                  </span>
                  <span className="shrink-0 text-muted-foreground text-xs">{p.decided_by}</span>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={busy}
                    aria-label={t("Revoke approval of {host}", { host: p.host })}
                    onClick={() => void run(() => api.revokeTaskTargetPin(taskId, p.id))}
                  >
                    {t("Revoke")}
                  </Button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-muted-foreground text-sm">{t("No host outside the scope has been approved.")}</p>
          )}
        </section>
        <Collapsible>
          <CollapsibleTrigger asChild>
            <Button variant="ghost" size="sm" className="self-start">
              <ChevronDownIcon data-icon="inline-start" />
              {t("Edit all rules")}
            </Button>
          </CollapsibleTrigger>
          <CollapsibleContent className="pt-3">{allRules(revision, () => void load())}</CollapsibleContent>
        </Collapsible>
      </CardContent>
      <AlertDialog open={confirmOff} onOpenChange={setConfirmOff}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Stop enforcing the scope?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("The agents of this task can then contact any host without asking. Use this only in an isolated lab.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => setGate(false)}>
              {t("Stop enforcing")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
