import { formatReportConfidence } from './report-confidence'
import { jsPDF } from 'jspdf'
import type { AnalysisResponse } from '@/api/types/incidents.types'

export function downloadIncidentPDF(result: AnalysisResponse) {
  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
  })

  const width = doc.internal.pageSize.getWidth()
  const height = doc.internal.pageSize.getHeight()
  const margin = 18
  const contentWidth = width - margin * 2

  let y = 0

  const navy = '#111318'
  const muted = '#64748B'
  const body = '#334155'

  doc.setProperties({
    title: `AEGIS-AI Incident ${result.incident_id}`,
    subject: 'Security Incident Investigation Report',
    author: 'AEGIS-AI Intelligence Engine',
    creator: 'AEGIS-AI',
  })

  function header() {
    doc.setFillColor(navy)
    doc.rect(0, 0, width, 29, 'F')
    doc.setFillColor('#E11D48')
    doc.rect(0, 29, width, 1.5, 'F')

    doc.setTextColor('#FFFFFF')
    doc.setFont('helvetica', 'bold')
    doc.setFontSize(23)
    doc.text('AEGIS-AI', margin, 13)

    doc.setFont('helvetica', 'normal')
    doc.setFontSize(9)
    doc.text(
      'CYBER THREAT INTELLIGENCE PLATFORM',
      margin,
      21,
    )

    y = 37
  }

  function ensureSpace(required: number) {
    if (y + required > height - 22) {
      doc.addPage()
      header()
    }
  }

  function paragraph(text: string) {
    doc.setFont('helvetica', 'normal')
    doc.setFontSize(10)
    doc.setTextColor(body)

    const lines: string[] = doc.splitTextToSize(
      text,
      contentWidth,
    )

    for (const line of lines) {
      ensureSpace(5)

      doc.setFont('helvetica', 'normal')
      doc.setFontSize(10)
      doc.setTextColor(body)
      doc.text(line, margin, y)

      y += 5
    }

    y += 1.5
  }

  function section(title: string) {
    ensureSpace(23)

    doc.setDrawColor('#CBD5E1')
    doc.setLineWidth(0.25)
    doc.line(margin, y, width - margin, y)

    y += 5.5

    doc.setFont('helvetica', 'bold')
    doc.setFontSize(12)
    doc.setTextColor(navy)
    doc.text(title, margin, y)

    y += 5.5
  }

  function list(items: string[]) {
    if (items.length === 0) {
      paragraph('No information available.')
      return
    }

    for (const item of items) {
      paragraph(`- ${item}`)
    }
  }

  header()

  doc.setFont('helvetica', 'bold')
  doc.setFontSize(18)
  doc.setTextColor(navy)
  doc.text('Incident Investigation Report', margin, y)

  y += 9

  paragraph(`Incident ID: ${result.incident_id}`)
  paragraph(`Exported: ${new Date().toISOString()}`)

  const cardWidth = (contentWidth - 8) / 3

  const severityColors: Record<string, string> = {
    CRITICAL: '#B91C1C',
    HIGH: '#C2410C',
    MEDIUM: '#A16207',
    LOW: '#15803D',
  }

  const severityColor =
    severityColors[result.severity] ?? navy

  const metrics = [
    {
      label: 'RISK SCORE',
      value: `${result.risk_score}/100`,
      color: severityColor,
    },
    {
      label: 'SEVERITY',
      value: result.severity,
      color: severityColor,
    },
    {
      label: 'CORRELATED EVENTS',
      value: String(result.event_count),
      color: navy,
    },
  ]

  ensureSpace(35)

  metrics.forEach((metric, index) => {
    const x = margin + index * (cardWidth + 4)

    doc.setFillColor('#F1F5F9')
    doc.roundedRect(
      x, y, cardWidth, 26, 2, 2, 'F',
    )

    doc.setFont('helvetica', 'normal')
    doc.setFontSize(8)
    doc.setTextColor(muted)
    doc.text(metric.label, x + 4, y + 8)

    doc.setFont('helvetica', 'bold')
    doc.setFontSize(16)
    doc.setTextColor(metric.color)
    doc.text(metric.value, x + 4, y + 19)
  })

  y += 35

  section('01 | Analysis Metadata')

  paragraph(
    `Analysis provider: ${
      result.provider === 'gemini'
        ? 'Google Gemini'
        : 'Local rule-based fallback'
    }`,
  )

  paragraph(`Model: ${result.model ?? 'Local fallback'}`)
  paragraph(`Reported confidence: ${formatReportConfidence(result.report.confidence)}`)
  paragraph(`Report delivery: ${
    result.cached ? 'Cached investigation' : 'Fresh investigation'
  }`)
  paragraph(`Evidence origin: ${result.evidence_origin}`)
  paragraph(`Test-tagged events: ${
    result.synthetic_event_count
  } of ${result.event_count}`)
  paragraph(
    'Simulation markers are not trusted proof of origin. ' +
    'Detected activity does not confirm successful exploitation.'
  )

  section('02 | Executive Summary')
  paragraph(result.report.executive_summary)

  section('03 | Threat Assessment')
  paragraph(result.report.threat_assessment)

  section('04 | Potential Impact')
  paragraph(result.report.potential_impact)

  section('05 | MITRE ATT&CK Intelligence')

  if (result.mitre_attack.length === 0) {
    paragraph('No candidate techniques mapped.')
  }

  for (const technique of result.mitre_attack) {
    paragraph(
      `${technique.technique_id} - ${technique.technique_name}`,
    )
    paragraph(`Tactic: ${technique.tactic}`)
    paragraph(`Mapping confidence: ${technique.confidence}`)
    paragraph(
      `Matched rules: ${technique.matched_rules.join(', ')}`,
    )
  }

  section('06 | Supporting Evidence')
  list(result.report.evidence)

  section('07 | Recommended Defensive Actions')
  list(result.report.recommended_actions)

  section('08 | Investigation Steps')
  list(result.report.investigation_steps)

  section('09 | Evidence Limitations')
  list(result.report.limitations)

  section('10 | Analyst Verification')
  paragraph(
    'This report supports defensive security investigations. ' +
    'AI-generated conclusions require independent human verification. ' +
    'Risk scores and MITRE mappings are analytical indicators, ' +
    'not confirmation of a successful attack.'
  )

  const totalPages = doc.getNumberOfPages()

  for (let page = 1; page <= totalPages; page++) {
    doc.setPage(page)

    doc.setDrawColor('#CBD5E1')
    doc.line(
      margin,
      height - 17,
      width - margin,
      height - 17,
    )

    doc.setFont('helvetica', 'normal')
    doc.setFontSize(8)
    doc.setTextColor(muted)

    doc.text(
      'AEGIS-AI Intelligence Engine | Analyst review recommended',
      margin,
      height - 11,
    )

    doc.text(
      `${page} / ${totalPages}`,
      width - margin,
      height - 6,
      { align: 'right' },
    )
  }

  doc.save(`AEGIS-AI-${result.incident_id}-report.pdf`)
}
