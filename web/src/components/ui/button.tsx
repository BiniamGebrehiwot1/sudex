import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { Slot } from "radix-ui"

import { cn } from "@/lib/utils"

const buttonVariants = cva(
  "group/button inline-flex shrink-0 items-center justify-center rounded-lg border border-transparent bg-clip-padding text-sm font-normal tracking-[0.16px] whitespace-nowrap transition-colors duration-70 outline-none select-none focus-visible:border-ring focus-visible:shadow-[inset_0_0_0_1px_var(--ring),inset_0_0_0_2px_var(--background)] disabled:pointer-events-none disabled:opacity-50 aria-invalid:border-support-error [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  {
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground hover:bg-primary-hover active:bg-primary-active",
        outline:
          "border-(--button-tertiary) bg-transparent text-(--button-tertiary) hover:bg-(--button-tertiary) hover:text-(--button-tertiary-foreground) aria-expanded:bg-layer-selected aria-expanded:text-foreground [&[role=combobox]]:border-transparent [&[role=combobox]]:border-b-border-strong [&[role=combobox]]:bg-field [&[role=combobox]]:text-foreground [&[role=combobox]]:hover:bg-(--field-hover)",
        secondary:
          "bg-(--button-secondary) text-(--button-secondary-foreground) hover:bg-(--button-secondary-hover) aria-expanded:bg-(--button-secondary-hover)",
        ghost:
          "text-link hover:bg-sidebar-accent hover:text-link aria-expanded:bg-sidebar-selected aria-expanded:text-foreground data-[size^=icon]:text-foreground data-[size^=icon]:hover:text-foreground",
        destructive:
          "bg-danger text-(--danger-foreground) hover:bg-danger-hover active:bg-danger-active",
        link: "text-link underline-offset-4 hover:underline",
      },
      size: {
        default:
          "h-8 gap-2 px-4 has-data-[icon=inline-end]:pr-2 has-data-[icon=inline-start]:pl-2",
        xs: "h-6 gap-1 rounded-[min(var(--radius-md),10px)] px-2 text-xs in-data-[slot=button-group]:rounded-lg has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5 [&_svg:not([class*='size-'])]:size-3",
        sm: "h-8 gap-1.5 rounded-[min(var(--radius-md),12px)] px-3 in-data-[slot=button-group]:rounded-lg has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5",
        lg: "h-10 gap-2 px-4 has-data-[icon=inline-end]:pr-2 has-data-[icon=inline-start]:pl-2",
        icon: "size-8",
        "icon-xs":
          "size-6 rounded-[min(var(--radius-md),10px)] in-data-[slot=button-group]:rounded-lg [&_svg:not([class*='size-'])]:size-3",
        "icon-sm":
          "size-8 rounded-[min(var(--radius-md),12px)] in-data-[slot=button-group]:rounded-lg",
        "icon-lg": "size-10",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
)

function Button({
  className,
  variant = "default",
  size = "default",
  asChild = false,
  ...props
}: React.ComponentProps<"button"> &
  VariantProps<typeof buttonVariants> & {
    asChild?: boolean
  }) {
  const Comp = asChild ? Slot.Root : "button"

  return (
    <Comp
      data-slot="button"
      data-variant={variant}
      data-size={size}
      className={cn(buttonVariants({ variant, size, className }))}
      {...props}
    />
  )
}

export { Button, buttonVariants }
