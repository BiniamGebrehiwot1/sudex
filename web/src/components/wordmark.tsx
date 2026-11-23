import { APP_CONFIG } from "@/config/app-config";
import { cn } from "@/lib/utils";

// The sudex wordmark: a root prompt, the name and a block cursor. Sizes are in em, so it scales
// with the font size of its container. The name follows the current text color.
export function Wordmark({ className }: { className?: string }) {
  return (
    <span className={cn("inline-flex items-baseline whitespace-nowrap font-mono font-semibold leading-none", className)}>
      <span aria-hidden="true" className="mr-[0.4em] text-[#ba4e00] dark:text-[#ff832b]">
        #
      </span>
      {APP_CONFIG.name}
      <span
        aria-hidden="true"
        className="ml-[0.087em] h-[0.978em] w-[0.6em] translate-y-[0.098em] bg-current motion-safe:animate-cursor-blink"
      />
    </span>
  );
}
