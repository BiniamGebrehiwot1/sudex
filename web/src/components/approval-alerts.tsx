"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { toast } from "sonner";

import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { InterceptPending } from "@/lib/types";

// One poll of the open approval requests for the whole console: the count in the side
// nav and the page title, a toast for a request that just arrived, and, when the
// operator turned them on for this browser, a desktop notification.

const Context = React.createContext<{ count: number }>({ count: 0 });

export const useApprovalCount = () => React.useContext(Context).count;

const DESKTOP_KEY = "sudex_desktop_alerts";
const APPROVALS = "/system/intercept/approvals";

// Desktop alerts are a choice per browser, so they live in its storage.
export function desktopAlertsOn(): boolean {
  try {
    return (
      typeof Notification !== "undefined" &&
      Notification.permission === "granted" &&
      localStorage.getItem(DESKTOP_KEY) === "on"
    );
  } catch {
    return false;
  }
}

// setDesktopAlerts turns them on or off and returns whether they are on now.
export async function setDesktopAlerts(on: boolean): Promise<boolean> {
  if (!on || typeof Notification === "undefined") {
    try {
      localStorage.removeItem(DESKTOP_KEY);
    } catch {
      // Without storage they are off anyway.
    }
    return false;
  }
  if ((await Notification.requestPermission()) !== "granted") return false;
  try {
    localStorage.setItem(DESKTOP_KEY, "on");
  } catch {
    return false;
  }
  return desktopAlertsOn();
}

function summary(p: InterceptPending): string {
  const who = p.agent_name || t("Agent");
  return p.task_id
    ? t("{who} of task {id} is waiting ({tool})", { who, id: p.task_id, tool: p.tool_name })
    : t("{who} is waiting ({tool})", { who, tool: p.tool_name });
}

const POLL_VISIBLE = 5000;
const POLL_HIDDEN = 15000;

export function ApprovalAlerts({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [count, setCount] = React.useState(0);

  React.useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let seen: Set<number> | null = null; // null until the first answer: the backlog is no news
    const poll = async () => {
      clearTimeout(timer);
      // A hidden page polls only when it has someone to tell.
      if (document.visibilityState !== "hidden" || desktopAlertsOn()) {
        try {
          const open = await api.interceptPending();
          if (!alive) return;
          const known = seen;
          const fresh = known ? open.filter((p) => !known.has(p.id)) : [];
          seen = new Set(open.map((p) => p.id));
          setCount(open.length);
          if (fresh.length > 0) announce(fresh);
        } catch {
          // The next poll tries again; the last known count stays.
        }
      }
      if (alive) timer = setTimeout(poll, document.visibilityState === "hidden" ? POLL_HIDDEN : POLL_VISIBLE);
    };
    const announce = (fresh: InterceptPending[]) => {
      const title = fresh.length === 1 ? t("Approval needed") : t("{count} approvals needed", { count: fresh.length });
      const body = summary(fresh[0]);
      if (!window.location.pathname.startsWith(APPROVALS))
        toast.warning(title, {
          id: "approval",
          description: body,
          duration: 15000,
          action: { label: t("Review"), onClick: () => router.push(APPROVALS) },
        });
      if (document.visibilityState === "hidden" && desktopAlertsOn()) {
        const n = new Notification(`sudex: ${title}`, { body, tag: "sudex-approval" });
        n.onclick = () => {
          window.focus();
          router.push(APPROVALS);
          n.close();
        };
      }
    };
    const onVisible = () => document.visibilityState === "visible" && void poll();
    document.addEventListener("visibilitychange", onVisible);
    void poll();
    return () => {
      alive = false;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [router]);

  // The tab says it too. Pages set their own title, so only the prefix is touched.
  React.useEffect(() => {
    const apply = () => {
      const bare = document.title.replace(/^\(\d+\+?\) /, "");
      const want = count > 0 ? `(${count > 99 ? "99+" : count}) ${bare}` : bare;
      if (document.title !== want) document.title = want;
    };
    apply();
    // Navigation can replace the title element itself, so the head is watched.
    const observer = new MutationObserver(apply);
    observer.observe(document.head, { childList: true, subtree: true, characterData: true });
    return () => observer.disconnect();
  }, [count]);

  const value = React.useMemo(() => ({ count }), [count]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}
