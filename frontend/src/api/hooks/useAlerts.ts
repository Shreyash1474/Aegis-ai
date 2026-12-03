// ===================
// © AngelaMos | 2026
// useAlerts.ts
//
// WebSocket alert stream hook with Zustand state and
// exponential reconnect
//
// Maintains a Zustand AlertState store holding the alert
// ring buffer (capped at ALERTS.MAX_ITEMS), connection
// status, and error state. useAlerts opens a WebSocket to
// WS_ENDPOINTS.ALERTS, validates incoming JSON frames
// against WebSocketAlertSchema via safeParse, stamps each
// with a crypto.randomUUID id, and prepends to the store.
// On close the hook schedules reconnection with exponential
// backoff (RECONNECT_BASE_MS * 2^attempt, capped at
// RECONNECT_MAX_MS). Cleanup on unmount closes the socket
// and clears the retry timer. Connects to api/types/
// websocket.types, config, components/alert-feed
// ===================

import { useEffect } from 'react'
import { useAuthStore } from '@/core/auth/auth.store'
import { toast } from 'sonner'
import { create } from 'zustand'
import { type WebSocketAlert, WebSocketAlertSchema } from '@/api/types'
import { ALERTS, WS_ENDPOINTS } from '@/config'

type ConnectionStatus =
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'disconnected'

interface AlertState {
  alerts: WebSocketAlert[]
  isConnected: boolean
  connectionStatus: ConnectionStatus
  connectionError: string | null
}

const useAlertStore = create<AlertState>()(() => ({
  alerts: [],
  isConnected: false,
  connectionStatus: 'disconnected',
  connectionError: null,
}))

let socket: WebSocket | null = null
let retryTimer: ReturnType<typeof setTimeout> | null = null
let retryCount = 0
let subscribers = 0
let socketOwner: string | null = null

const NOTIFICATION_COOLDOWN_MS = 10000
let lastNotificationAt = -Infinity

function notifyHighRisk(alert: WebSocketAlert) {
  if (alert.severity !== 'HIGH') return

  const now = performance.now()

  if (now - lastNotificationAt < NOTIFICATION_COOLDOWN_MS) {
    return
  }

  lastNotificationAt = now

  toast.error(
    alert.test_tagged
      ? 'High-risk test activity'
      : 'High-risk threat detected',
    {
      description:
        'Source: ' + alert.source_ip +
        ' | Score: ' +
        Math.round(alert.threat_score * 100) +
        '/100',
      duration: 5000,
      id: alert.id,
    },
  )
}


function updateStatus(
  status: ConnectionStatus,
  error: string | null = null,
) {
  useAlertStore.setState({
    connectionStatus: status,
    isConnected: status === 'connected',
    connectionError: error,
  })
}

function getWsUrl(): string {
  const protocol =
    window.location.protocol === 'https:' ? 'wss:' : 'ws:'

  return `${protocol}//${window.location.host}${WS_ENDPOINTS.ALERTS}`
}

function scheduleReconnect() {
  if (subscribers === 0 || retryTimer !== null) return

  const delay = Math.min(
    ALERTS.RECONNECT_BASE_MS * 2 ** Math.min(retryCount, 10),
    ALERTS.RECONNECT_MAX_MS,
  )

  retryCount += 1

  updateStatus(
    'reconnecting',
    'Live alert connection interrupted',
  )

  retryTimer = setTimeout(() => {
    retryTimer = null
    connect()
  }, delay)
}

function connect() {
  const user = useAuthStore.getState().user
  if (!user || user.id !== socketOwner || !['admin', 'analyst'].includes(user.role)) return

  if (subscribers === 0 || socket !== null) return

  updateStatus(
    retryCount > 0 ? 'reconnecting' : 'connecting',
  )

  let ws: WebSocket

  try {
    ws = new WebSocket(getWsUrl())
  } catch {
    scheduleReconnect()
    return
  }

  socket = ws

  ws.onopen = () => {
    if (socket !== ws) return

    retryCount = 0
    updateStatus('connected')
  }

  ws.onmessage = (event) => {
    if (socket !== ws || typeof event.data !== 'string') return
    if (useAuthStore.getState().user?.id !== socketOwner) return

    try {
      const parsed = WebSocketAlertSchema.safeParse(
        JSON.parse(event.data),
      )

      if (!parsed.success) return

      const alert = parsed.data

      if (
        alert.id &&
        useAlertStore.getState().alerts.some(
          (item) => item.id === alert.id,
        )
      ) {
        return
      }

      notifyHighRisk(alert)


      useAlertStore.setState((state) => {
        if (
          alert.id &&
          state.alerts.some((item) => item.id === alert.id)
        ) {
          return state
        }

        return {
          alerts: [alert, ...state.alerts].slice(
            0,
            ALERTS.MAX_ITEMS,
          ),
        }
      })
    } catch {
      // Ignore malformed frames without interrupting the stream.
    }
  }

  ws.onclose = () => {
    if (socket !== ws) return

    socket = null

    if (subscribers > 0) {
      scheduleReconnect()
    } else {
      updateStatus('disconnected')
    }
  }

  ws.onerror = () => {
    if (socket !== ws) return
    ws.close()
  }
}

function disconnect() {
  if (retryTimer !== null) {
    clearTimeout(retryTimer)
    retryTimer = null
  }

  const ws = socket
  socket = null

  if (ws) {
    ws.onopen = null
    ws.onmessage = null
    ws.onerror = null
    ws.onclose = null
    ws.close()
  }

  retryCount = 0
  lastNotificationAt = -Infinity
  useAlertStore.setState({ alerts: [] })
  toast.dismiss()
  updateStatus('disconnected')
}

useAuthStore.subscribe((state, previous) => {
  if (
    state.user?.id !== previous.user?.id ||
    state.user?.role !== previous.user?.role
  ) {
    disconnect()
    socketOwner = null
    subscribers = 0
  }
})

export function useAlerts() {
  const state = useAlertStore()
  const user = useAuthStore((auth) => auth.user)
  const owner = user?.id ?? null
  const role = user?.role

  useEffect(() => {
    if (!owner || !role || !['admin', 'analyst'].includes(role)) {
      return
    }

    if (socketOwner !== owner) {
      disconnect()
      socketOwner = owner
      subscribers = 0
    }

    subscribers += 1

    if (subscribers === 1) {
      connect()
    }

    return () => {
      if (socketOwner !== owner) return

      subscribers = Math.max(0, subscribers - 1)

      if (subscribers === 0) {
        disconnect()
        socketOwner = null
      }
    }
  }, [owner, role])

  if (!owner || socketOwner !== owner) {
    return {
      alerts: [],
      isConnected: false,
      connectionStatus: 'disconnected' as const,
      connectionError: null,
    }
  }

  return state
}
