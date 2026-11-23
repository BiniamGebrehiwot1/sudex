import { ShapeIndicator } from "@/components/ui/shape-indicator";
import { indicatorKind, type StatusDomain, statusMeta, type Tone, toneDot } from "@/lib/status";
import { cn } from "@/lib/utils";

export function StatusBadge({
  domain,
  value,
  className,
}: {
  domain: StatusDomain;
  value: string;
  /** Kept for call sites; every status now shows its shape. */
  dot?: boolean;
  className?: string;
}) {
  return (
    <span className={cn("inline-flex items-center gap-2 whitespace-nowrap align-middle text-xs", className)}>
      <ShapeIndicator kind={indicatorKind(domain, value)} />
      {statusMeta(domain, value).label}
    </span>
  );
}

export function ToneDot({ tone }: { tone: Tone }) {
  return <span className={cn("size-2 rounded-full", toneDot[tone])} />;
}
