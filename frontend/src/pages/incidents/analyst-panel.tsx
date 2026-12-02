import { formatReportConfidence } from './report-confidence'
import {
  LuBrain,
  LuDownload,
  LuSparkles,
} from 'react-icons/lu'
import { useAnalyzeIncident } from '@/api/hooks/useIncidents'
import { ApiError, ApiErrorCode } from '@/core/api'
import { downloadIncidentPDF } from './report-pdf'
import styles from './incidents.module.scss'

function investigationError(error: unknown): string {
  if (!(error instanceof ApiError)) {
    return 'Investigation failed. Please try again.'
  }

  switch (error.statusCode) {
    case 401:
      return 'Your session is invalid or expired. Please log in again.'
    case 403:
      return 'Access denied for this investigation.'
    case 404:
      return 'Incident changed or no longer exists. Refresh incidents.'
    case 409:
      return 'An investigation is already running. Wait a few seconds and retry.'
    case 429:
      return 'Request limit reached. Please wait before retrying.'
    case 503:
      return 'Investigation service temporarily unavailable. Please retry.'
    default:
      if (error.code === ApiErrorCode.TIMEOUT) {
        return 'Investigation timed out. Please retry shortly.'
      }

      return error.getUserMessage()
  }
}

interface AnalystPanelProps {
  incidentId: string
}

function ReportList({
  title,
  items,
}: {
  title: string
  items: string[]
}) {
  return (
    <section className={styles.reportSection}>
      <h4>{title}</h4>
      <ul>
        {items.map((item, index) => (
          <li key={`${index}-${item}`}>{item}</li>
        ))}
      </ul>
    </section>
  )
}

export function AnalystPanel({
  incidentId,
}: AnalystPanelProps) {
  const analysis = useAnalyzeIncident()
  const result = analysis.data
  const report = result?.report

  function downloadReport() {
    if (!result) return

    const content = [
      'AEGIS-AI SECURITY INVESTIGATION REPORT',
      '=====================================',
      '',
      `Incident: ${result.incident_id}`,
      `Exported: ${new Date().toISOString()}`,
      `Severity: ${result.severity}`,
      `Risk score: ${result.risk_score}/100`,
      `Correlated events: ${result.event_count}`,
      `Provider: ${result.provider}`,
      `Evidence origin: ${result.evidence_origin}`,
      `Test-tagged events: ${result.synthetic_event_count}`,
      `Cached report: ${result.cached ? 'Yes' : 'No'}`,
      `Model: ${result.model ?? 'Local fallback'}`,
      `Confidence: ${formatReportConfidence(result.report.confidence)}`,
      '',
      'EXECUTIVE SUMMARY',
      result.report.executive_summary,
      '',
      'THREAT ASSESSMENT',
      result.report.threat_assessment,
      '',
      'POTENTIAL IMPACT',
      result.report.potential_impact,
      '',
      'MITRE ATT&CK',
      ...result.mitre_attack.map(
        (item) =>
          `${item.technique_id}: ${item.technique_name} (${item.confidence})`,
      ),
      '',
      'EVIDENCE',
      ...result.report.evidence.map((item) => `- ${item}`),
      '',
      'RECOMMENDED ACTIONS',
      ...result.report.recommended_actions.map(
        (item) => `- ${item}`,
      ),
      '',
      'INVESTIGATION STEPS',
      ...result.report.investigation_steps.map(
        (item) => `- ${item}`,
      ),
      '',
      'LIMITATIONS',
      ...result.report.limitations.map(
        (item) => `- ${item}`,
      ),
      '',
      'AI-assisted analysis. Human verification required.',
    ].join('\n')

    const blob = new Blob([content], {
      type: 'text/plain;charset=utf-8',
    })

    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')

    link.href = url
    link.download = `AEGIS-AI-${incidentId}-report.txt`

    document.body.appendChild(link)
    link.click()
    link.remove()

    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return (
    <section className={styles.analystPanel}>
      <div className={styles.cardHeader}>
        <div className={styles.analystTitle}>
          <LuBrain size={24} />
          <div>
            <h3>AI SOC Analyst</h3>
            <span className={styles.muted}>
              AI-assisted security investigation
            </span>
          </div>
        </div>

        {result && (
          <span className={styles.providerBadge}>
            {result.provider === 'gemini'
              ? 'GEMINI AI'
              : 'LOCAL FALLBACK'}
          </span>
        )}
      </div>

      <p>
        Generate or retrieve an investigation report using correlated
        security evidence, risk metrics and MITRE ATT&CK
        intelligence.
      </p>

      <button
        type="button"
        className={styles.analyzeButton}
        disabled={analysis.isPending}
        onClick={() => analysis.mutate(incidentId)}
      >
        <LuSparkles />
        {analysis.isPending
          ? 'Investigating incident...'
          : result
            ? 'Retrieve investigation'
            : 'Generate AI investigation'}
      </button>

      {analysis.isPending && (
        <div role="status" className={styles.analysisLoading}>
          <div className={styles.spinner} />
          <div>
            <strong>Analyzing security evidence</strong>
            <p>
              Evaluating threat patterns, potential impact
              and defensive recommendations. This may take
              up to 60 seconds.
            </p>
          </div>
        </div>
      )}

      {analysis.isError && (
        <div role="alert" className={styles.warning}>
          {investigationError(analysis.error)}
        </div>
      )}

      {result && report && !analysis.isPending && (
        <div className={styles.report}>
          <div className={styles.cardHeader}>
            <div>
              <h3>Investigation Report</h3>
              <span className={styles.muted}>
                {result.model ?? 'Local rule-based analysis'}
              </span>
            </div>

            <div className={styles.exportButtons}>
              <button
                type="button"
                onClick={downloadReport}
              >
                <LuDownload />
                Download TXT
              </button>

              <button
                type="button"
                className={styles.pdfButton}
                onClick={() => downloadIncidentPDF(result)}
              >
                <LuDownload />
                Download PDF
              </button>
            </div>
          </div>

          {result.provider === 'local-fallback' && (
            <div className={styles.warning}>
              External AI is unavailable. This report was
              generated using local fallback logic.
            </div>
          )}

          <div className={styles.analysisMetadata}>
            <span>
              {result.provider === 'local-fallback'
                ? 'LOCAL ANALYSIS'
                : result.cached
                  ? 'CACHED REPORT'
                  : 'FRESH AI ANALYSIS'}
            </span>
            <small>
              {result.cached
                ? 'Retrieved from Redis without a new Gemini request.'
                : result.provider === 'gemini'
                  ? 'Generated using the Gemini AI service.'
                  : 'Generated using local defensive analysis.'}
            </small>
          </div>

          <div className={styles.evidenceBanner}>
            <strong>Investigation evidence</strong>
            <span>
              Origin: {result.evidence_origin}
            </span>
            <span>
              {result.synthetic_event_count} of{' '}
              {result.event_count} events carry a simulation marker.
            </span>
            <small>
              Evidence markers are not proof of origin or compromise.
            </small>
          </div>

          <div className={styles.confidence}>
            <span>Reported confidence</span>
            <strong>{formatReportConfidence(report.confidence)}</strong>
          </div>

          <section className={styles.reportSection}>
            <h4>Executive Summary</h4>
            <p>{report.executive_summary}</p>
          </section>

          <section className={styles.reportSection}>
            <h4>Threat Assessment</h4>
            <p>{report.threat_assessment}</p>
          </section>

          <section className={styles.reportSection}>
            <h4>Potential Impact</h4>
            <p>{report.potential_impact}</p>
          </section>

          <ReportList
            title="Supporting Evidence"
            items={report.evidence}
          />

          <ReportList
            title="Recommended Defensive Actions"
            items={report.recommended_actions}
          />

          <ReportList
            title="Investigation Steps"
            items={report.investigation_steps}
          />

          <ReportList
            title="Evidence Limitations"
            items={report.limitations}
          />

          <div className={styles.disclaimer}>
            AEGIS-AI Intelligence Engine · Analyst review recommended.
          </div>
        </div>
      )}
    </section>
  )
}
