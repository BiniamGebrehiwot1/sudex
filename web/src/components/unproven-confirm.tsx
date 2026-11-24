"use client";

import * as React from "react";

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
import { t } from "@/i18n";
import { type ApiError, api } from "@/lib/api";
import type { FindingStatus } from "@/lib/types";

// Confirming a finding that nothing recorded supports has to be insisted on. Every
// place that changes a status goes through the two functions below; the dialog itself
// is mounted once, in the main layout.

// UnprovenCancelled is thrown when the operator decides not to confirm after all.
export class UnprovenCancelled extends Error {}

type Ask = { count: number; answer: (ok: boolean) => void };
let ask: ((a: Ask) => void) | null = null;

function confirmUnproven(count: number): Promise<boolean> {
  return new Promise((resolve) => {
    if (ask) ask({ count, answer: resolve });
    else resolve(false);
  });
}

async function insisting<T>(call: (acceptUnproven: boolean) => Promise<T>): Promise<T> {
  try {
    return await call(false);
  } catch (e) {
    const refused = e as Partial<ApiError>;
    if (refused.code !== "unproven") throw e;
    if (!(await confirmUnproven(refused.unproven ?? 1))) throw new UnprovenCancelled();
    return call(true);
  }
}

export const setFindingStatus = (id: string, status: FindingStatus) =>
  insisting((accept) => api.setFindingStatus(id, status, accept));

export const bulkSetFindingStatus = (ids: string[], status: FindingStatus) =>
  insisting((accept) => api.bulkSetFindingStatus(ids, status, accept));

export function UnprovenConfirmHost() {
  const [current, setCurrent] = React.useState<Ask | null>(null);
  React.useEffect(() => {
    ask = setCurrent;
    return () => {
      ask = null;
    };
  }, []);
  function close(ok: boolean) {
    current?.answer(ok);
    setCurrent(null);
  }
  return (
    <AlertDialog open={current !== null} onOpenChange={(open) => !open && close(false)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t("Confirm without evidence?")}</AlertDialogTitle>
          <AlertDialogDescription>
            {t(
              "{count} of the chosen findings have no captured traffic, recorded tool output or successful retest behind them. Confirm only what you have checked yourself; the report will say that no evidence was recorded.",
              { count: current?.count ?? 1 },
            )}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
          <AlertDialogAction
            onClick={(e) => {
              e.preventDefault();
              close(true);
            }}
          >
            {t("Confirm anyway")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
