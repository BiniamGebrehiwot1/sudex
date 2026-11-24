"use client";

import * as React from "react";

import Link from "next/link";

import { CheckIcon, ChevronRightIcon } from "@/components/icons";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

// ModelMissingAlert says, before a task is filled in, that nothing would run it.
export function ModelMissingAlert({ profiles, loaded }: { profiles: LLMProfile[]; loaded: boolean }) {
  if (!loaded || profiles.length > 0) return null;
  return (
    <Alert variant="destructive">
      <AlertTitle>{t("No AI model is set up")}</AlertTitle>
      <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
        {t("You can create the task, but it will wait until a model is set up.")}
        <Button asChild size="sm" variant="outline">
          <Link href="/system/llm">{t("Set up a model")}</Link>
        </Button>
      </AlertDescription>
    </Alert>
  );
}

interface Step {
  title: string;
  help: string;
  href?: string;
  done: boolean;
  optional?: boolean;
}

// GettingStarted replaces the empty task list: what is needed before the first task.
export function GettingStarted() {
  const [model, setModel] = React.useState<boolean | null>(null);
  const [channel, setChannel] = React.useState<boolean | null>(null);

  React.useEffect(() => {
    let alive = true;
    api
      .llmProfiles()
      .then((list) => alive && setModel(list.length > 0))
      .catch(() => undefined);
    api
      .notifyChannels()
      .then((list) => alive && setChannel(list.some((c) => c.enabled)))
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);

  const steps: Step[] = [
    {
      title: t("Set up an AI model"),
      help: t("The agents need one to work. Enter its key on the model page."),
      href: "/system/llm",
      done: model === true,
    },
    {
      title: t("Get alerts when approval is needed"),
      help: t("Optional: Telegram, email and others. A call that nobody answers stays blocked."),
      href: "/system/notify",
      done: channel === true,
      optional: true,
    },
    {
      title: t("Create a task"),
      help: t("Say what may be tested and what to achieve, with New task at the top right."),
      done: false,
    },
  ];
  return (
    <section className="mx-4 border border-dashed p-6 lg:mx-6" aria-labelledby="getting-started">
      <h2 id="getting-started" className="text-lg">
        {t("Getting started")}
      </h2>
      <ol className="mt-4 flex flex-col">
        {steps.map((s, i) => {
          const body = (
            <>
              <span
                className={cn(
                  "flex size-6 shrink-0 items-center justify-center rounded-full border text-xs tabular-nums",
                  s.done && "border-support-success text-support-success",
                )}
              >
                {s.done ? <CheckIcon className="size-4" /> : i + 1}
              </span>
              <span className="min-w-0 flex-1">
                <span className="block font-medium text-sm">
                  {s.title}
                  {s.done && <span className="sr-only"> ({t("done")})</span>}
                </span>
                <span className="block text-muted-foreground text-xs">{s.help}</span>
              </span>
              {s.href && <ChevronRightIcon className="size-4 shrink-0 text-muted-foreground" />}
            </>
          );
          return (
            <li key={s.title} className="border-t first:border-t-0">
              {s.href ? (
                <Link
                  href={s.href}
                  className="flex items-center gap-3 px-2 py-3 hover:bg-muted focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
                >
                  {body}
                </Link>
              ) : (
                <div className="flex items-center gap-3 px-2 py-3">{body}</div>
              )}
            </li>
          );
        })}
      </ol>
    </section>
  );
}
