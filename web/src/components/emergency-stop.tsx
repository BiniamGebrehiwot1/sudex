"use client";

import * as React from "react";

import { toast } from "sonner";

import { OctagonXIcon } from "@/components/icons";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { EmergencyStop } from "@/lib/types";

interface StopContext {
  state: EmergencyStop | null;
  set: (s: EmergencyStop) => void;
}

const Context = React.createContext<StopContext>({ state: null, set: () => undefined });

// EmergencyStopProvider keeps the header button and the banner on one state, and picks
// up a stop or a release made in another browser.
export function EmergencyStopProvider({ children }: { children: React.ReactNode }) {
  const [state, setState] = React.useState<EmergencyStop | null>(null);
  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const next = await api.emergencyStop();
        if (alive) setState(next);
      } catch {
        // The last known state stays: a failed poll must not hide an active stop.
      }
    };
    void load();
    const stop = setVisibleInterval(load, 5000);
    return () => {
      alive = false;
      stop();
    };
  }, []);
  const value = React.useMemo(() => ({ state, set: setState }), [state]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function EmergencyStopButton() {
  const { state, set } = React.useContext(Context);
  const [open, setOpen] = React.useState(false);
  const [reason, setReason] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  async function stop() {
    setBusy(true);
    try {
      const next = await api.engageEmergencyStop(reason.trim());
      set(next);
      setOpen(false);
      setReason("");
      toast.success(t("Everything is stopped. {count} tasks were paused.", { count: next.tasks_paused }));
    } catch (e) {
      // The dialog stays open: the operator must see that it did not work.
      toast.error(t("The stop failed, try again: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  // The banner is on the page and scrolls away; the header always says it.
  if (state?.active)
    return (
      <span className="flex h-12 items-center gap-2 px-3 font-medium text-destructive text-sm">
        <OctagonXIcon className="size-4" /> <span className="hidden lg:inline">{t("Everything is stopped")}</span>
      </span>
    );
  return (
    <>
      <Button
        variant="destructive"
        className="h-12 px-3"
        onClick={() => setOpen(true)}
        aria-label={t("Stop everything")}
      >
        <OctagonXIcon /> <span className="hidden lg:inline">{t("Stop everything")}</span>
      </Button>
      <AlertDialog open={open} onOpenChange={(v) => !busy && setOpen(v)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Stop everything now?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                "Pauses every task, ends every chat turn and running command, and blocks new work until you release the stop. Nothing is deleted.",
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="grid gap-2">
            <Label htmlFor="stop-reason">{t("Reason (optional)")}</Label>
            <Input id="stop-reason" value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} disabled={busy} />
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={busy}
              onClick={(e) => {
                e.preventDefault();
                void stop();
              }}
            >
              {busy && <Spinner data-icon="inline-start" />}
              {t("Stop everything")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

export function EmergencyStopBanner() {
  const { state, set } = React.useContext(Context);
  const [busy, setBusy] = React.useState(false);

  async function release() {
    setBusy(true);
    try {
      set(await api.releaseEmergencyStop());
      toast.success(t("Released. Tasks stay paused until you resume them."));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!state?.active) return null;
  const at = state.at ? new Date(state.at).toLocaleString(intlLocale) : "";
  return (
    <Alert variant="destructive" className="rounded-none border-x-0 border-t-0">
      <OctagonXIcon />
      <AlertTitle>{t("Everything is stopped")}</AlertTitle>
      <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <p>
            {[state.by, at, state.reason].filter(Boolean).join(" · ")}
            {" — "}
            {t("{tasks} tasks paused, {chats} chat turns ended, {processes} processes killed.", {
              tasks: state.tasks_paused,
              chats: state.chats_stopped,
              processes: state.processes_killed,
            })}
          </p>
          {state.problems?.map((p) => (
            <p key={p} className="text-destructive">
              {p}
            </p>
          ))}
        </div>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void release()}>
          {busy && <Spinner data-icon="inline-start" />}
          {t("Release the stop")}
        </Button>
      </AlertDescription>
    </Alert>
  );
}
