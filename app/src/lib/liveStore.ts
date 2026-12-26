import { useSyncExternalStore } from 'react'
import { EMPTY_TRAFFIC } from '@/lib/ipc'
import type { LogEntry, TrafficStats, UpdateProgress } from '@/lib/types'

export const SPARKLINE_POINTS = 28
export const MAX_LIVE_LOGS = 500

export interface TrafficSnapshot {
  traffic: TrafficStats
  speedHistory: number[]
}

const emptyHistory = () => Array.from({ length: SPARKLINE_POINTS }, () => 0)

let trafficSnap: TrafficSnapshot = {
  traffic: EMPTY_TRAFFIC,
  speedHistory: emptyHistory(),
}
let logsSnap: LogEntry[] = []
let updateProgressSnap: UpdateProgress | null = null

const trafficListeners = new Set<() => void>()
const logListeners = new Set<() => void>()
const updateProgressListeners = new Set<() => void>()

function notifyTraffic() {
  for (const fn of trafficListeners) fn()
}

export function seedTrafficStore(initial: TrafficStats) {
  trafficSnap = {
    traffic: initial,
    speedHistory: emptyHistory(),
  }
  notifyTraffic()
}

export function pushTrafficSample(sample: TrafficStats) {
  trafficSnap = {
    traffic: sample,
    speedHistory: [...trafficSnap.speedHistory.slice(1), sample.downBps + sample.upBps],
  }
  notifyTraffic()
}

export function resetTrafficStore() {
  trafficSnap = {
    traffic: EMPTY_TRAFFIC,
    speedHistory: emptyHistory(),
  }
  notifyTraffic()
}

let logsFlushRaf: number | null = null

function notifyLogsNow() {
  if (logsFlushRaf !== null && typeof cancelAnimationFrame === 'function') {
    cancelAnimationFrame(logsFlushRaf)
    logsFlushRaf = null
  }
  for (const fn of logListeners) fn()
}

// Coalesce bursty Debug log pushes to at most one React re-render per animation frame.
function scheduleLogsNotify() {
  if (typeof requestAnimationFrame !== 'function') {
    notifyLogsNow()
    return
  }
  if (logsFlushRaf !== null) return
  logsFlushRaf = requestAnimationFrame(() => {
    logsFlushRaf = null
    for (const fn of logListeners) fn()
  })
}

export function seedLogsStore(initial: LogEntry[]) {
  logsSnap =
    initial.length > MAX_LIVE_LOGS ? initial.slice(initial.length - MAX_LIVE_LOGS) : [...initial]
  notifyLogsNow()
}

export function pushLogEntry(entry: LogEntry) {
  const next = [...logsSnap, entry]
  logsSnap = next.length > MAX_LIVE_LOGS ? next.slice(next.length - MAX_LIVE_LOGS) : next
  scheduleLogsNotify()
}

export function clearLogsStore() {
  logsSnap = []
  notifyLogsNow()
}

export function setUpdateProgressStore(progress: UpdateProgress | null) {
  updateProgressSnap = progress
  for (const fn of updateProgressListeners) fn()
}

export function getTrafficSnapshot(): TrafficSnapshot {
  return trafficSnap
}

export function getLogsSnapshot(): LogEntry[] {
  return logsSnap
}

export function getUpdateProgressSnapshot(): UpdateProgress | null {
  return updateProgressSnap
}

function subscribeTraffic(cb: () => void) {
  trafficListeners.add(cb)
  return () => {
    trafficListeners.delete(cb)
  }
}

function subscribeLogs(cb: () => void) {
  logListeners.add(cb)
  return () => {
    logListeners.delete(cb)
  }
}

function subscribeUpdateProgress(cb: () => void) {
  updateProgressListeners.add(cb)
  return () => {
    updateProgressListeners.delete(cb)
  }
}

export function useTrafficStore(): TrafficSnapshot {
  return useSyncExternalStore(subscribeTraffic, getTrafficSnapshot, getTrafficSnapshot)
}

export function useLogsStore(): LogEntry[] {
  return useSyncExternalStore(subscribeLogs, getLogsSnapshot, getLogsSnapshot)
}

export function useUpdateProgressStore(): UpdateProgress | null {
  return useSyncExternalStore(
    subscribeUpdateProgress,
    getUpdateProgressSnapshot,
    getUpdateProgressSnapshot,
  )
}
