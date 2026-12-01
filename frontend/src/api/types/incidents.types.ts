export type EvidenceOrigin =
  | 'synthetic'
  | 'mixed'
  | 'unverified'

export type IncidentSeverity =
  | 'CRITICAL'
  | 'HIGH'
  | 'MEDIUM'
  | 'LOW'

export interface MitreTechnique {
  technique_id: string
  technique_name: string
  tactic: string
  confidence: string
  matched_rules: string[]
  reference: string
}

export interface Incident {
  incident_id: string
  source_ip: string
  event_count: number
  synthetic_event_count: number
  evidence_origin: EvidenceOrigin
  risk_score: number
  severity: IncidentSeverity
  first_seen: string
  last_seen: string
  matched_rules: string[]
  targeted_paths: string[]
  event_ids: string[]
  risk_breakdown: Record<string, number>
  mitre_attack: MitreTechnique[]
}

export interface IncidentsResponse {
  total_incidents: number
  events_analyzed: number
  truncated: boolean
  correlation_window_minutes: number
  minimum_events: number
  incidents: Incident[]
}

export interface AnalystReport {
  executive_summary: string
  threat_assessment: string
  potential_impact: string
  evidence: string[]
  recommended_actions: string[]
  investigation_steps: string[]
  confidence: string
  limitations: string[]
}

export interface AnalysisResponse {
  incident_id: string
  risk_score: number
  severity: IncidentSeverity
  event_count: number
  synthetic_event_count: number
  evidence_origin: EvidenceOrigin
  mitre_attack: MitreTechnique[]
  provider: 'gemini' | 'local-fallback'
  model?: string
  cached: boolean
  report: AnalystReport
}
