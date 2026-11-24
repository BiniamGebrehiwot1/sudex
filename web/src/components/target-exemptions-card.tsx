"use client";

import * as React from "react";

import { toast } from "sonner";

import { PlusIcon, ShieldCheckIcon, Trash2Icon } from "@/components/icons";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { TargetExemption } from "@/lib/types";

const key = (e: TargetExemption) => `${e.host}:${e.port}`;

// TargetExemptionsCard edits the hosts no task has to ask about (package indexes and
// the like). The server validates every entry; the list here is what it stored.
export function TargetExemptionsCard() {
  const [list, setList] = React.useState<TargetExemption[]>([]);
  const [derived, setDerived] = React.useState<TargetExemption[]>([]);
  const [host, setHost] = React.useState("");
  const [port, setPort] = React.useState("443");
  const [note, setNote] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [loaded, setLoaded] = React.useState(false);

  React.useEffect(() => {
    api
      .targetExemptions()
      .then((r) => {
        setList(r.exemptions);
        setDerived(r.derived);
        setLoaded(true);
      })
      .catch((e) => setError((e as Error).message));
  }, []);

  async function save(next: TargetExemption[]) {
    setBusy(true);
    setError("");
    try {
      setList((await api.setTargetExemptions(next)).exemptions ?? next);
      toast.success(t("Saved"));
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-support-success" /> {t("Hosts that never need approval")}
        </CardTitle>
        <CardDescription>
          {t(
            "Every task may reach these without asking, whatever its scope. Use it for package indexes and services of your own. One exact host and port each; block rules still win.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <ul className="flex flex-col gap-1.5">
          {list.map((e) => (
            <li key={key(e)} className="flex items-center gap-2 border px-2.5 py-1.5 text-sm">
              <span className="min-w-0 truncate font-mono text-xs">{key(e)}</span>
              <span className="min-w-0 flex-1 truncate text-muted-foreground text-xs">{e.note}</span>
              <Button
                size="icon-xs"
                variant="ghost"
                disabled={busy}
                aria-label={t("Remove {host}", { host: key(e) })}
                onClick={() => void save(list.filter((x) => key(x) !== key(e)))}
              >
                <Trash2Icon className="text-destructive" />
              </Button>
            </li>
          ))}
          {derived.map((e) => (
            <li key={`derived-${key(e)}`} className="flex items-center gap-2 border border-dashed px-2.5 py-1.5 text-sm">
              <span className="min-w-0 flex-1 truncate font-mono text-xs">{key(e)}</span>
              <span className="shrink-0 text-muted-foreground text-xs">{t("From the configuration")}</span>
            </li>
          ))}
        </ul>
        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void save([...list, { host: host.trim(), port: Number(port), note: note.trim() }]).then((ok) => {
              if (!ok) return;
              setHost("");
              setNote("");
            });
          }}
        >
          <Input className="h-8 w-44 font-mono text-sm" placeholder="pypi.org" aria-label={t("Host")} value={host} onChange={(e) => setHost(e.target.value)} />
          <Input className="h-8 w-20 text-sm" type="number" min={1} max={65535} aria-label={t("Port")} value={port} onChange={(e) => setPort(e.target.value)} />
          <Input className="h-8 w-40 text-sm" placeholder={t("Note (optional)")} aria-label={t("Note (optional)")} value={note} onChange={(e) => setNote(e.target.value)} />
          <Button type="submit" size="sm" variant="outline" disabled={busy || !loaded || !host.trim() || !Number(port)}>
            <PlusIcon /> {t("Add")}
          </Button>
        </form>
        {error && <p className="text-destructive text-xs">{error}</p>}
      </CardContent>
    </Card>
  );
}
