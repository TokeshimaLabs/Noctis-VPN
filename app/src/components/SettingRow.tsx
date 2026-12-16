import { useId } from 'react'
import { Switch } from '@/components/ui/switch'
import { cn } from '@/lib/utils'

interface SettingRowProps {
  title: string
  desc: string
  checked: boolean
  disabled?: boolean
  onChange: (value: boolean) => void
}

export function SettingRow({ title, desc, checked, disabled, onChange }: SettingRowProps) {
  const id = useId()
  return (
    <div className="flex items-center justify-between gap-3">
      <label
        htmlFor={id}
        className={cn(
          'flex min-w-0 flex-1 flex-col',
          disabled ? 'cursor-not-allowed opacity-60' : 'cursor-pointer',
        )}
      >
        <span className="text-sm">{title}</span>
        <span className="text-xs text-muted-foreground">{desc}</span>
      </label>
      <Switch id={id} checked={checked} disabled={disabled} onCheckedChange={onChange} />
    </div>
  )
}
