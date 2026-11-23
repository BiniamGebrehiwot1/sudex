import * as React from "react"

import { cn } from "@/lib/utils"

function Textarea({ className, ...props }: React.ComponentProps<"textarea">) {
  return (
    <textarea
      data-slot="textarea"
      className={cn(
        // field-sizing-content auto-grows the textarea to its content; cap the
        // growth (and scroll past it) so a large paste can't blow a dialog past the
        // viewport. Call sites can override via a max-h-* class (twMerge wins).
        "flex field-sizing-content max-h-[45vh] min-h-16 w-full overflow-auto rounded-lg border-0 border-b border-border-strong bg-field hover:bg-(--field-hover) px-4 py-2 text-base transition-colors placeholder:text-muted-foreground focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:outline-2 aria-invalid:-outline-offset-2 aria-invalid:outline-support-error md:text-sm",
        className
      )}
      {...props}
    />
  )
}

export { Textarea }
