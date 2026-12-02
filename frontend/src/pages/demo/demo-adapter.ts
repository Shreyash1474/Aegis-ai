import type { ThreatEvent } from '@/api/types'
import { DEMO_EVENTS } from './demo-data'

export function createDemoThreats(): ThreatEvent[] {
  const now = Date.now()

  return DEMO_EVENTS.map((event, index) => ({
    id: `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`,
    created_at: new Date(now - index * 45000).toISOString(),
    source_ip: event.sourceIp,
    request_method: index === 0 || index === 5 ? 'POST' : 'GET',
    request_path: event.path,
    status_code: event.category === 'HTTP_DOS' ? 503 : 403,
    response_size: 128,
    user_agent: 'AEGIS-AI-SYNTHETIC-TEST/DEMO',
    threat_score: event.score,
    severity: event.severity,
    component_scores: {},
    geo: {
      country: event.country,
      city: event.city,
      lat: event.lat,
      lon: event.lon,
    },
    matched_rules: [event.category],
    model_version: null,
    reviewed: false,
    review_label: null,
  }))
}

export const DEMO_GLOBE_POINTS = DEMO_EVENTS.map(event => ({
  id: event.id,
  lat: event.lat,
  lon: event.lon,
  severity: event.severity,
  country: event.country,
  city: event.city,
  sourceIp: event.sourceIp,
  score: event.score,
  path: event.path,
  synthetic: true,
}))
