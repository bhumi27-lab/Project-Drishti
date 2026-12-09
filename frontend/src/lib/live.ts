// Live events (/api/v1/ws/events). One connection for the whole app; components
// listen through useLiveEvent. The mock emitter stands in for the socket. With VITE_USE_MOCKS=false
// the real socket supplies "log" and "alert" events, and the emitter keeps feeding every other kind.
import { useEffect, useRef, useSyncExternalStore } from 'react'
import type { LiveEvent } from '@/types'
import { fromApiMessage } from './adapters'
import { API_BASE, USE_MOCKS } from './constants'

type Handler = (e: LiveEvent) => void

const handlers = new Set<Handler>()
const statusListeners = new Set<() => void>()
let connected = false

function setConnected(v: boolean) {
  connected = v
  for (const l of statusListeners) l()
}

const dispatch = (e: LiveEvent) => {
  for (const h of handlers) h(e)
}

/** Mock stream. In live mode it must not produce the kinds the real socket owns. */
function connectMocks(): () => void {
  let unsubscribe = () => {}
  let cancelled = false
  void import('@/mocks/emitter').then((m) => {
    if (cancelled) return
    unsubscribe = m.subscribe((e) => {
      if (USE_MOCKS || (e.type !== 'log' && e.type !== 'alert')) dispatch(e)
    })
    if (USE_MOCKS) setConnected(true)
  })
  return () => {
    cancelled = true
    unsubscribe()
    if (USE_MOCKS) setConnected(false)
  }
}

function connectSocket(): () => void {
  let ws: WebSocket | null = null
  let closed = false
  let retry = 0
  let timer = 0
  const open = () => {
    ws = new WebSocket(`${API_BASE.replace(/^http/, 'ws')}/api/v1/ws/events`)
    ws.onopen = () => {
      retry = 0
      setConnected(true)
    }
    ws.onmessage = (m) => {
      try {
        const e = fromApiMessage(JSON.parse(String(m.data)))
        if (e) dispatch(e)
      } catch {
        // ignore malformed frames
      }
    }
    ws.onclose = () => {
      setConnected(false)
      if (!closed) timer = window.setTimeout(open, Math.min(30_000, 1000 * 2 ** retry++))
    }
  }
  open()
  return () => {
    closed = true
    clearTimeout(timer)
    ws?.close()
  }
}

function connect(): () => void {
  const stopMocks = connectMocks()
  if (USE_MOCKS) return stopMocks
  const stopSocket = connectSocket()
  return () => {
    stopMocks()
    stopSocket()
  }
}

/** Mount once (AppLayout). Opens the stream while the app shell is on screen. */
export function useLiveConnection() {
  useEffect(() => connect(), [])
}

/** Call `handler` for every live event while `enabled`. The latest handler is always used. */
export function useLiveEvent(handler: Handler, enabled = true) {
  const ref = useRef(handler)
  useEffect(() => {
    ref.current = handler
  })
  useEffect(() => {
    if (!enabled) return
    const h: Handler = (e) => ref.current(e)
    handlers.add(h)
    return () => {
      handlers.delete(h)
    }
  }, [enabled])
}

export function useLiveStatus(): boolean {
  return useSyncExternalStore(
    (cb) => {
      statusListeners.add(cb)
      return () => statusListeners.delete(cb)
    },
    () => connected,
  )
}
