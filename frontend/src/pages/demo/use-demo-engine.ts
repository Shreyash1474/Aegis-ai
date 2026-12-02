import { useEffect, useState } from 'react'
import type { ThreatEvent, WebSocketAlert } from '@/api/types'
import { createDemoThreats } from './demo-adapter'

const MAX_EVENTS = 50
const INTERVAL_MS = 8000

export function useDemoEngine() {
  const [threats, setThreats] = useState(createDemoThreats)
  const [running, setRunning] = useState(true)

  useEffect(() => {
    if (!running) return

    const timer = window.setInterval(() => {
      if (document.hidden) return

      const templates = createDemoThreats()
      const template =
        templates[Math.floor(Math.random() * templates.length)]

      if (!template) return

      const threat: ThreatEvent = {
        ...template,
        id: crypto.randomUUID(),
        created_at: new Date().toISOString(),
      }

      setThreats(previous =>
        [threat, ...previous].slice(0, MAX_EVENTS)
      )
    }, INTERVAL_MS)

    return () => window.clearInterval(timer)
  }, [running])

  const alerts: WebSocketAlert[] = threats.map(threat => ({
    id: threat.id,
    event: 'threat',
    timestamp: threat.created_at,
    source_ip: threat.source_ip,
    request_method: threat.request_method,
    request_path: threat.request_path,
    threat_score: threat.threat_score,
    severity: threat.severity,
    component_scores: threat.component_scores,
    matched_rules: threat.matched_rules ?? [],
    test_tagged: true,
  }))

  const globePoints = threats.flatMap(threat => {
    const { lat, lon, country, city } = threat.geo

    if (lat === null || lon === null) return []

    return [{
      id: threat.id,
      lat,
      lon,
      country,
      city,
      severity: threat.severity,
      sourceIp: threat.source_ip,
      score: threat.threat_score,
      path: threat.request_path,
      synthetic: true,
    }]
  })

  function reset() {
    setThreats(createDemoThreats())
  }

  return {
    threats,
    alerts,
    globePoints,
    running,
    setRunning,
    reset,
  }
}
