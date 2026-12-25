import { useCallback, useLayoutEffect, useRef, useState } from 'react'
import { ChevronDown, ChevronUp, X } from 'lucide-react'
import { cn } from '@/lib/utils'

interface ProcessChipListProps {
  items: string[]
  onRemove: (item: string) => void
}

const TWO_ROW_MAX_PX = 60 // ~2 rows of 26px chips + 6px gap
const FIVE_ROW_MAX_PX = 156 // ~5 rows of 26px chips + 6px gap

export function ProcessChipList({ items, onRemove }: ProcessChipListProps) {
  const containerRef = useRef<HTMLDivElement>(null)
  const [expanded, setExpanded] = useState(false)
  const [overflowsTwoRows, setOverflowsTwoRows] = useState(false)

  const measureOverflow = useCallback(() => {
    const el = containerRef.current
    if (!el) return
    const nextOverflows = el.scrollHeight > TWO_ROW_MAX_PX + 2
    setOverflowsTwoRows(nextOverflows)
    if (!nextOverflows) {
      setExpanded(false)
    }
  }, [])

  useLayoutEffect(() => {
    measureOverflow()
    const el = containerRef.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(measureOverflow)
    observer.observe(el)
    return () => observer.disconnect()
  }, [items, measureOverflow])

  if (items.length === 0) return null

  return (
    <div className="flex flex-col gap-1.5">
      <div
        ref={containerRef}
        style={{
          maxHeight: expanded ? `${FIVE_ROW_MAX_PX}px` : `${TWO_ROW_MAX_PX}px`,
        }}
        className={cn(
          'flex flex-wrap gap-1.5 overflow-y-auto pr-1 transition-[max-height] duration-150',
        )}
      >
        {items.map((item) => (
          <button
            key={item}
            type="button"
            title={`Удалить ${item}`}
            aria-label={`Удалить процесс ${item}`}
            onClick={() => onRemove(item)}
            className="inline-flex h-[26px] max-w-full items-center gap-1.5 rounded-md border border-turq-border bg-turq-soft px-2 font-mono-num text-xs text-turq-text cursor-pointer"
          >
            <span className="min-w-0 truncate">{item}</span>
            <X className="size-3 shrink-0" aria-hidden="true" />
          </button>
        ))}
      </div>
      {overflowsTwoRows ? (
        <button
          type="button"
          aria-expanded={expanded}
          onClick={() => setExpanded((prev) => !prev)}
          className="inline-flex w-fit items-center gap-1 text-xs font-medium text-turq-text hover:underline cursor-pointer"
        >
          {expanded ? (
            <>
              <ChevronUp className="size-3.5" aria-hidden="true" />
              Свернуть
            </>
          ) : (
            <>
              <ChevronDown className="size-3.5" aria-hidden="true" />
              Показать все ({items.length})
            </>
          )}
        </button>
      ) : null}
    </div>
  )
}
