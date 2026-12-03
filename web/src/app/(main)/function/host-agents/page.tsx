"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { toast } from "sonner";

import { CopyIcon, KeyRoundIcon, PlusIcon, RefreshCwIcon, ServerIcon } from "@/components/icons";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { ADDomainController, HostAgent, HostAgentEnrollToken, HostAgentMintedToken, Task } from "@/lib/types";
import { copyText } from "@/lib/utils";

// An agent that has not checked in for this long is shown as offline. The agent
// heartbeats every minute by default.
const ONLINE_WINDOW_MS = 5 * 60 * 1000;

const TTL_OPTIONS: { value: string; label: string }[] = [
  { value: "1", label: t("1 hour") },
  { value: "24", label: t("24 hours") },
  { value: "168", label: t("7 days") },
  { value: "0", label: t("No expiry") },
];

function taskLabel(task: Task): string {
  return task.name?.trim() || task.description.trim() || `#${task.id}`;
}

function formatTime(value?: string | null): string {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString(intlLocale);
}

// timeAgo renders how long ago a timestamp was, in the UI language.
function timeAgo(value?: string | null): string {
  if (!value) return t("never");
  const then = new Date(value).getTime();
  if (Number.isNaN(then)) return t("never");
  const secs = Math.round((then - Date.now()) / 1000);
  const rtf = new Intl.RelativeTimeFormat(intlLocale, { numeric: "auto" });
  const abs = Math.abs(secs);
  if (abs < 60) return rtf.format(secs, "second");
  if (abs < 3600) return rtf.format(Math.round(secs / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(secs / 3600), "hour");
  return rtf.format(Math.round(secs / 86400), "day");
}

function yesNo(v?: boolean | null): string {
  if (v == null) return "—";
  return v ? t("Yes") : t("No");
}

function AgentStatus({ agent }: { agent: HostAgent }) {
  if (agent.status === "revoked") {
    return <Badge variant="secondary">{t("Revoked")}</Badge>;
  }
  const seen = agent.last_seen ? new Date(agent.last_seen).getTime() : 0;
  if (seen && Date.now() - seen < ONLINE_WINDOW_MS) {
    return (
      <Badge variant="outline" className="border-emerald-400 text-emerald-600">
        {t("Online")}
      </Badge>
    );
  }
  return (
    <Badge variant="outline" className="border-amber-400 text-amber-600">
      {t("Offline")}
    </Badge>
  );
}

function TokenStatus({ token }: { token: HostAgentEnrollToken }) {
  if (token.revoked) return <Badge variant="secondary">{t("Revoked")}</Badge>;
  if (token.expires_at && new Date(token.expires_at).getTime() < Date.now()) {
    return <Badge variant="secondary">{t("Expired")}</Badge>;
  }
  return (
    <Badge variant="outline" className="border-emerald-400 text-emerald-600">
      {t("Active")}
    </Badge>
  );
}

function SectionCard({
  title,
  hint,
  action,
  children,
}: {
  title: string;
  hint: string;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <Card>
      <CardContent className="p-0">
        <div className="flex items-start justify-between gap-3 border-b px-4 py-3">
          <div>
            <h2 className="font-medium text-sm">{title}</h2>
            <p className="mt-0.5 text-muted-foreground text-xs">{hint}</p>
          </div>
          {action}
        </div>
        {children}
      </CardContent>
    </Card>
  );
}

function Empty({ text }: { text: string }) {
  return <p className="px-4 py-8 text-center text-muted-foreground text-sm">{text}</p>;
}

// ---- page ----

function HostAgentsInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState(searchParams.get("task") ?? "");
  const [agents, setAgents] = React.useState<HostAgent[]>([]);
  const [tokens, setTokens] = React.useState<HostAgentEnrollToken[]>([]);
  const [dcs, setDcs] = React.useState<ADDomainController[]>([]);
  const [loading, setLoading] = React.useState(true);

  const [mintOpen, setMintOpen] = React.useState(false);
  const [label, setLabel] = React.useState("");
  const [ttl, setTtl] = React.useState("24");
  const [minting, setMinting] = React.useState(false);
  const [minted, setMinted] = React.useState<HostAgentMintedToken | null>(null);

  // Tasks for the selector; default to the active task, else the newest.
  React.useEffect(() => {
    api
      .tasks()
      .then(({ tasks: list, active }) => {
        setTasks(list);
        setTaskId((cur) => cur || active || list[0]?.id || "");
      })
      .catch(() => toast.error(t("Failed to load tasks")))
      .finally(() => setLoading(false));
  }, []);

  const load = React.useCallback(async () => {
    if (!taskId) return;
    const [ta, dc] = await Promise.all([api.taskHostAgents(taskId), api.taskADControllers(taskId)]);
    setAgents(ta.agents);
    setTokens(ta.tokens);
    setDcs(dc);
  }, [taskId]);

  React.useEffect(() => {
    if (!taskId) return;
    setAgents([]);
    setTokens([]);
    setDcs([]);
    load().catch(() => toast.error(t("Failed to load host agents")));
    return setVisibleInterval(load, 10000);
  }, [taskId, load]);

  function selectTask(id: string) {
    setTaskId(id);
    router.replace(`/function/host-agents?task=${encodeURIComponent(id)}`);
  }

  function openMint() {
    setLabel("");
    setTtl("24");
    setMinted(null);
    setMintOpen(true);
  }

  async function handleMint() {
    setMinting(true);
    try {
      setMinted(await api.mintHostAgentToken(taskId, { label: label.trim(), ttl_hours: Number(ttl) }));
      load().catch(() => undefined);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setMinting(false);
    }
  }

  async function handleRevokeAgent(agent: HostAgent) {
    if (
      !window.confirm(
        t('Revoke agent "{name}"? It stops being able to report immediately.', { name: agent.name || `#${agent.id}` }),
      )
    )
      return;
    try {
      await api.revokeHostAgent(agent.id);
      toast.success(t("Agent revoked"));
      load().catch(() => undefined);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleRevokeToken(token: HostAgentEnrollToken) {
    if (!window.confirm(t("Revoke this enrollment token? Agents already enrolled with it keep working."))) return;
    try {
      await api.revokeHostAgentToken(taskId, token.id);
      toast.success(t("Token revoked"));
      load().catch(() => undefined);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function copy(text: string) {
    if (await copyText(text)) toast.success(t("Copied"));
    else toast.error(t("Copy failed"));
  }

  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const runCommand = minted ? `sudex-agent -server ${origin} -token ${minted.token} -sweep` : "";

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <div className="flex items-center gap-2.5">
        <ServerIcon className="h-5 w-5 shrink-0" />
        <div>
          <h1 className="font-normal text-2xl">{t("Host agents")}</h1>
          <p className="mt-0.5 text-muted-foreground text-sm">
            {t(
              "Collectors installed on in-scope hosts. They report the host's open ports, can sweep the task's allowed network, and identify Active Directory domain controllers.",
            )}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="w-full max-w-sm space-y-1.5">
          <Label className="font-medium text-muted-foreground text-xs">{t("Task")}</Label>
          <Select value={taskId} onValueChange={(v) => v && selectTask(String(v))} disabled={tasks.length === 0}>
            <SelectTrigger className="w-full">
              <SelectValue placeholder={loading ? t("Loading…") : t("No tasks yet")} />
            </SelectTrigger>
            <SelectContent>
              {tasks.map((task) => (
                <SelectItem key={task.id} value={task.id}>
                  {taskLabel(task)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="flex items-center gap-2">
          {taskId && (
            <Button variant="ghost" size="sm" asChild>
              <Link href={`/function/tasks/detail?id=${encodeURIComponent(taskId)}`}>{t("Open task")}</Link>
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            disabled={!taskId}
            onClick={() => load().catch(() => toast.error(t("Failed to load host agents")))}
          >
            <RefreshCwIcon className="h-4 w-4" />
            {t("Refresh")}
          </Button>
          <Button size="sm" disabled={!taskId} onClick={openMint}>
            <PlusIcon className="h-4 w-4" />
            {t("Enroll an agent")}
          </Button>
        </div>
      </div>

      {!loading && !taskId ? (
        <Card>
          <CardContent>
            <Empty text={t("Create a task first: agents enroll into one task and only act inside its scope.")} />
          </CardContent>
        </Card>
      ) : (
        <>
          <SectionCard
            title={t("Agents")}
            hint={t(
              "Each agent reports its own host's open ports. Open services, including those found by sweeps, are on the task's Assets tab.",
            )}
          >
            {agents.length === 0 ? (
              <Empty text={t("No agents have enrolled in this task yet.")} />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>{t("Name")}</TableHead>
                    <TableHead>{t("Host")}</TableHead>
                    <TableHead>{t("Addresses")}</TableHead>
                    <TableHead>{t("OS")}</TableHead>
                    <TableHead className="text-right">{t("Open ports")}</TableHead>
                    <TableHead>{t("Status")}</TableHead>
                    <TableHead>{t("Last seen")}</TableHead>
                    <TableHead className="w-[90px]" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {agents.map((agent) => {
                    const hi = agent.host_info ?? {};
                    return (
                      <TableRow key={agent.id} className={agent.status === "revoked" ? "opacity-50" : ""}>
                        <TableCell className="font-medium">{agent.name || `#${agent.id}`}</TableCell>
                        <TableCell>{hi.hostname || "—"}</TableCell>
                        <TableCell className="max-w-[220px]">
                          <span className="block truncate font-mono text-xs" title={(hi.ips ?? []).join(", ")}>
                            {(hi.ips ?? []).join(", ") || "—"}
                          </span>
                        </TableCell>
                        <TableCell>{hi.os || "—"}</TableCell>
                        <TableCell className="text-right tabular-nums">{hi.posture?.open_ports ?? "—"}</TableCell>
                        <TableCell>
                          <AgentStatus agent={agent} />
                        </TableCell>
                        <TableCell className="text-muted-foreground text-sm" title={formatTime(agent.last_seen)}>
                          {timeAgo(agent.last_seen)}
                        </TableCell>
                        <TableCell className="text-right">
                          {agent.status === "active" && (
                            <Button
                              size="sm"
                              variant="ghost"
                              className="text-destructive hover:text-destructive"
                              onClick={() => handleRevokeAgent(agent)}
                            >
                              {t("Revoke")}
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            )}
          </SectionCard>

          <SectionCard
            title={t("Domain controllers")}
            hint={t(
              "Hosts with LDAP open that answered as Active Directory domain controllers. Only hosts inside the task's scope are recorded.",
            )}
          >
            {dcs.length === 0 ? (
              <Empty text={t("No domain controllers found yet.")} />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>{t("Host")}</TableHead>
                    <TableHead>{t("Domain")}</TableHead>
                    <TableHead>{t("Site")}</TableHead>
                    <TableHead>{t("Functional level")}</TableHead>
                    <TableHead>{t("Global catalog")}</TableHead>
                    <TableHead>{t("Found by")}</TableHead>
                    <TableHead>{t("Last seen")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {dcs.map((dc) => (
                    <TableRow key={dc.id}>
                      <TableCell>
                        <div className="font-medium">{dc.dns_host_name || "—"}</div>
                        <div className="font-mono text-muted-foreground text-xs">
                          {dc.ip}:{dc.port}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div>{dc.domain || "—"}</div>
                        {dc.forest && dc.forest !== dc.domain && (
                          <div className="text-muted-foreground text-xs">
                            {t("Forest: {forest}", { forest: dc.forest })}
                          </div>
                        )}
                      </TableCell>
                      <TableCell>{dc.site || "—"}</TableCell>
                      <TableCell className="text-sm">{dc.domain_level_name || "—"}</TableCell>
                      <TableCell>{yesNo(dc.global_catalog)}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1">
                          {dc.source === "rootdse" ? (
                            <Badge variant="outline" className="border-sky-400 text-sky-600">
                              {t("LDAP query")}
                            </Badge>
                          ) : (
                            <Badge variant="outline" className="border-amber-400 text-amber-600">
                              {t("DNS only")}
                            </Badge>
                          )}
                          {dc.source === "rootdse" && dc.advertised && <Badge variant="secondary">{t("In DNS")}</Badge>}
                        </div>
                      </TableCell>
                      <TableCell className="text-muted-foreground text-sm" title={formatTime(dc.last_seen)}>
                        {timeAgo(dc.last_seen)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </SectionCard>

          <SectionCard
            title={t("Enrollment tokens")}
            hint={t(
              "An agent trades a token once for its own credential. Revoking a token does not revoke agents already enrolled with it.",
            )}
            action={
              <Button size="sm" variant="outline" disabled={!taskId} onClick={openMint}>
                <KeyRoundIcon className="h-4 w-4" />
                {t("New token")}
              </Button>
            }
          >
            {tokens.length === 0 ? (
              <Empty text={t("No enrollment tokens for this task.")} />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>{t("Label")}</TableHead>
                    <TableHead>{t("Created")}</TableHead>
                    <TableHead>{t("Expires")}</TableHead>
                    <TableHead className="text-right">{t("Agents enrolled")}</TableHead>
                    <TableHead>{t("Status")}</TableHead>
                    <TableHead className="w-[90px]" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {tokens.map((token) => (
                    <TableRow key={token.id} className={token.revoked ? "opacity-50" : ""}>
                      <TableCell>{token.label || "—"}</TableCell>
                      <TableCell className="text-muted-foreground text-sm">{formatTime(token.created_at)}</TableCell>
                      <TableCell className="text-muted-foreground text-sm">
                        {token.expires_at ? formatTime(token.expires_at) : t("No expiry")}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{token.use_count}</TableCell>
                      <TableCell>
                        <TokenStatus token={token} />
                      </TableCell>
                      <TableCell className="text-right">
                        {!token.revoked && (
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-destructive hover:text-destructive"
                            onClick={() => handleRevokeToken(token)}
                          >
                            {t("Revoke")}
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </SectionCard>
        </>
      )}

      <Sheet open={mintOpen} onOpenChange={setMintOpen}>
        <SheetContent side="right" className="flex flex-col gap-0 p-0 sm:max-w-md">
          <SheetHeader className="border-b px-6 py-4">
            <SheetTitle>{t("Enroll an agent")}</SheetTitle>
            <SheetDescription className="text-xs">
              {t("Create a token for this task, then run the agent on the host with it.")}
            </SheetDescription>
          </SheetHeader>

          {minted ? (
            <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-6 py-5">
              <p className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-amber-800 text-xs dark:border-amber-700 dark:bg-amber-950 dark:text-amber-200">
                {t("Copy the token now. It is shown only once; the server keeps only its hash.")}
              </p>
              <div className="space-y-1.5">
                <Label className="font-medium text-muted-foreground text-xs">{t("Enrollment token")}</Label>
                <div className="flex items-center gap-2">
                  <code className="min-w-0 flex-1 break-all rounded bg-muted px-2 py-1.5 font-mono text-xs">
                    {minted.token}
                  </code>
                  <Button size="icon" variant="outline" aria-label={t("Copy")} onClick={() => copy(minted.token)}>
                    <CopyIcon className="h-4 w-4" />
                  </Button>
                </div>
              </div>
              <div className="space-y-1.5">
                <Label className="font-medium text-muted-foreground text-xs">{t("Run on the host")}</Label>
                <div className="flex items-start gap-2">
                  <code className="min-w-0 flex-1 break-all rounded bg-muted px-2 py-1.5 font-mono text-xs">
                    {runCommand}
                  </code>
                  <Button size="icon" variant="outline" aria-label={t("Copy")} onClick={() => copy(runCommand)}>
                    <CopyIcon className="h-4 w-4" />
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  {t(
                    "-sweep also scans the task's allowed network; leave it out to report only this host. Hosts with LDAP open are checked for Active Directory either way.",
                  )}
                </p>
              </div>
            </div>
          ) : (
            <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-6 py-5">
              <div className="space-y-1.5">
                <Label htmlFor="token-label" className="font-medium text-muted-foreground text-xs">
                  {t("Label (optional)")}
                </Label>
                <Input
                  id="token-label"
                  placeholder={t("e.g. DC subnet jump host")}
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label className="font-medium text-muted-foreground text-xs">{t("Valid for")}</Label>
                <Select value={ttl} onValueChange={(v) => v && setTtl(String(v))}>
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {TTL_OPTIONS.map((o) => (
                      <SelectItem key={o.value} value={o.value}>
                        {o.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className="text-muted-foreground text-xs">
                  {t(
                    "Only the first use of a token needs it to be valid. Enrolled agents keep working after it expires.",
                  )}
                </p>
              </div>
            </div>
          )}

          <SheetFooter className="flex-row justify-end gap-2 border-t px-6 py-4">
            {minted ? (
              <Button onClick={() => setMintOpen(false)}>{t("Done")}</Button>
            ) : (
              <>
                <Button variant="outline" onClick={() => setMintOpen(false)}>
                  {t("Cancel")}
                </Button>
                <Button onClick={handleMint} disabled={minting || !taskId}>
                  {minting ? t("Creating…") : t("Create token")}
                </Button>
              </>
            )}
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function HostAgentsPage() {
  return (
    <React.Suspense fallback={null}>
      <HostAgentsInner />
    </React.Suspense>
  );
}
