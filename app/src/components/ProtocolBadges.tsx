import { Badge } from '@/components/ui/badge'

interface ProtocolBadgesProps {
  protocol: string
  security?: string
}

export function ProtocolBadges({ protocol, security }: ProtocolBadgesProps) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <Badge variant="default">{protocol}</Badge>
      {security ? <Badge variant="secondary">{security}</Badge> : null}
    </span>
  )
}
