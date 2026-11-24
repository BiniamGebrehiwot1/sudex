"use client";

import { useEffect, useState } from "react";

import Link from "next/link";

import { EmergencyStopButton } from "@/components/emergency-stop";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Wordmark } from "@/components/wordmark";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

// Carbon UI shell header: 48px, full width above the side nav, on the tokens of the current theme.
export function AppHeader() {
  const currentUser = useCurrentUser();
  const [version, setVersion] = useState("");

  useEffect(() => {
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, []);

  return (
    <header
      className={cn(
        "z-50 flex h-12 w-full shrink-0 items-center justify-between border-b bg-background text-foreground",
        "[html[data-navbar-style=scroll]_&]:relative [html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0",
      )}
    >
      <div className="flex min-w-0 items-center">
        <SidebarTrigger className="size-12" />
        <Link
          prefetch={false}
          href="/function/tasks"
          className="flex h-12 items-center gap-2 px-3 text-sm focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
        >
          <Wordmark className="text-lg" />
        </Link>
        <div className="ml-2 hidden sm:block">
          <SearchDialog />
        </div>
      </div>
      <div className="flex items-center">
        {version && (
          <span className="hidden px-3 text-muted-foreground text-xs tabular-nums md:inline">
            {t("Version · {version}", { version })}
          </span>
        )}
        <EmergencyStopButton />
        <LayoutControls />
        <ThemeSwitcher />
        <div className="px-2">
          <AccountSwitcher users={[currentUser]} />
        </div>
      </div>
    </header>
  );
}
