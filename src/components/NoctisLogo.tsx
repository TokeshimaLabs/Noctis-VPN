import { cn } from '@/lib/utils'

interface NoctisLogoProps {
  className?: string
}

export function NoctisLogo({ className }: NoctisLogoProps) {
  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      className={cn('size-8 shrink-0', className)}
      aria-hidden="true"
    >
      <rect width="64" height="64" rx="14" fill="#060709" />
      <rect
        x="0.75"
        y="0.75"
        width="62.5"
        height="62.5"
        rx="13.25"
        stroke="var(--border-strong)"
        strokeWidth="1.5"
      />
      <path
        d="M20.5 18.5C13.5 22 10.5 31 13.5 39C16.5 47 25.5 50.5 33.5 47C35.8 46 37.8 44.4 39.2 42.4"
        stroke="#F7F9FA"
        strokeWidth="4.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M20.5 18.5C18.5 24.5 20.5 30 23.5 32.5L32 21L49.5 45.5V19.5L43 28.5"
        stroke="#F7F9FA"
        strokeWidth="4.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <polygon points="32,29.5 36.2,33.7 32,37.9 27.8,33.7" fill="#00DFC8" />
    </svg>
  )
}
