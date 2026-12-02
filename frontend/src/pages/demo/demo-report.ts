import { jsPDF } from 'jspdf'
import { DEMO_REPORT } from './demo-data'

export function downloadDemoReport() {
  const doc = new jsPDF()
  const width = doc.internal.pageSize.getWidth()
  const height = doc.internal.pageSize.getHeight()
  const margin = 18
  let y = 48

  function header() {
    doc.setFillColor(12, 13, 18)
    doc.rect(0, 0, width, 36, 'F')

    doc.setTextColor(255, 255, 255)
    doc.setFont('helvetica', 'bold')
    doc.setFontSize(23)
    doc.text('AEGIS-AI', margin, 15)

    doc.setFontSize(10)
    doc.setTextColor(251, 113, 133)
    doc.text('SECURITY INTELLIGENCE REPORT', margin, 24)

    doc.setTextColor(245, 158, 11)
    doc.setFontSize(9)
    doc.text('SIMULATED DEMONSTRATION', margin, 30)
  }

  function section(title: string, content: string) {
    doc.setFont('helvetica', 'normal')
    doc.setFontSize(11)

    const lines = doc.splitTextToSize(
      content,
      width - margin * 2
    )

    const required = 16 + lines.length * 5

    if (y + required > height - 20) {
      doc.addPage()
      header()
      y = 48
    }

    doc.setFont('helvetica', 'bold')
    doc.setFontSize(13)
    doc.setTextColor(190, 18, 60)
    doc.text(title, margin, y)
    y += 8

    doc.setFont('helvetica', 'normal')
    doc.setFontSize(11)
    doc.setTextColor(45, 48, 58)
    doc.text(lines, margin, y)
    y += lines.length * 5 + 10
  }

  header()

  section(
    'Report Information',
    'Environment: Public demonstration\n' +
    'Provider: Offline sample report\n' +
    'Generated: ' + new Date().toISOString() + '\n' +
    'Evidence: Fictional security scenarios'
  )

  section(
    'Executive Summary',
    DEMO_REPORT.executiveSummary
  )

  section(
    'Threat Assessment',
    DEMO_REPORT.threatAssessment
  )

  section(
    'Potential Impact',
    DEMO_REPORT.potentialImpact
  )

  section(
    'Confidence',
    DEMO_REPORT.confidence
  )

  section(
    'Recommended Actions',
    DEMO_REPORT.recommendedActions
      .map((action, index) => `${index + 1}. ${action}`)
      .join('\n')
  )

  section(
    'Limitations',
    DEMO_REPORT.limitations
  )

  const pages = doc.getNumberOfPages()

  for (let page = 1; page <= pages; page++) {
    doc.setPage(page)

    doc.setDrawColor(220, 220, 225)
    doc.line(margin, height - 16, width - margin, height - 16)

    doc.setFontSize(8)
    doc.setTextColor(100, 100, 110)

    doc.text(
      'AEGIS-AI | Fictional demonstration report',
      margin,
      height - 10
    )

    doc.text(
      `${page}/${pages}`,
      width - margin,
      height - 10,
      { align: 'right' }
    )
  }

  doc.save('AEGIS-AI-Sample-Investigation.pdf')
}
