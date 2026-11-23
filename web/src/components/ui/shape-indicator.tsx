import type { IndicatorKind } from "@/lib/status";
import { cn } from "@/lib/utils";

// Shapes and kind -> shape/color pairing follow Carbon's ShapeIndicator. Paths are from
// @carbon/icons (Apache-2.0), inlined so the app does not pull in the IBM packages.
const CAUTION = ["M8 4.088 12.315 12H3.685z", "M12.3154,12H3.6846L8,4.0884,12.3154,12M14,13,8,2,2,13Z"];
const LOW = ["M4 4H12V12H4z", "M12,4v8H4V4h8m1-1H3V13H13V3Z"];
const DIAMOND = [
  "M8,2.4142,13.5858,8,8,13.5858,2.4142,8,8,2.4142",
  "M8,2.4142,13.5858,8,8,13.5858,2.4142,8,8,2.4142M8,1,1,8l7,7,7-7L8,1Z",
];
const CIRCLE = ["M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2Z"];

// paths[0] is the body, paths[1] (when present) the outline.
const SHAPES: Record<IndicatorKind, { paths: string[]; body: string; outline?: string }> = {
  failed: {
    paths: [
      "M12.887,11.4727a5.9936,5.9936,0,0,0-8.36-8.3594Z",
      "M3.113,4.5273a5.9936,5.9936,0,0,0,8.36,8.3594Z",
    ],
    body: "fill-status-red",
  },
  critical: { paths: ["M13 13 3 13 3 3 13 3z"], body: "fill-status-red" },
  high: { paths: CAUTION, body: "fill-status-red" },
  medium: { paths: DIAMOND, body: "fill-status-orange", outline: "fill-status-orange-outline" },
  low: { paths: LOW, body: "fill-status-yellow", outline: "fill-status-yellow-outline" },
  cautious: { paths: CAUTION, body: "fill-status-yellow", outline: "fill-status-yellow-outline" },
  undefined: { paths: DIAMOND, body: "fill-status-purple" },
  stable: { paths: CIRCLE, body: "fill-status-green" },
  informative: { paths: LOW, body: "fill-status-blue" },
  incomplete: {
    paths: ["M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2Zm0 2a4.004 4.004 0 0 1 4 4H4a4.004 4.004 0 0 1 4-4Z"],
    body: "fill-status-blue",
  },
  draft: {
    paths: ["M8,4A4,4,0,1,1,4,8,4.0045,4.0045,0,0,1,8,4M8,2a6,6,0,1,0,6,6A6,6,0,0,0,8,2Z"],
    body: "fill-status-gray",
  },
};

// Decorative: always pair it with a visible or sr-only text label.
export function ShapeIndicator({ kind, className }: { kind: IndicatorKind; className?: string }) {
  const { paths, body, outline } = SHAPES[kind];
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className={cn("size-4 shrink-0", className)}>
      {paths.map((d, i) => (
        <path key={d} d={d} className={i === 1 && outline ? outline : body} />
      ))}
    </svg>
  );
}
