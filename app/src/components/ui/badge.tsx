import * as React from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'

const badgeVariants = cva(
  'inline-flex shrink-0 items-center whitespace-nowrap rounded-md border px-2 py-0.5 text-xs font-medium font-mono-num leading-tight',
  {
    variants: {
      variant: {
        default: 'border-turq-border bg-turq-soft text-turq-text',
        secondary: 'border-border bg-elevated text-foreground',
        muted: 'border-border bg-card text-muted-foreground',
        warn: 'border-[rgba(251,191,36,0.38)] bg-elevated text-warn',
        destructive: 'border-[rgba(248,113,113,0.32)] bg-[var(--danger-soft)] text-destructive',
      },
    },
    defaultVariants: {
      variant: 'secondary',
    },
  },
)

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />
}
