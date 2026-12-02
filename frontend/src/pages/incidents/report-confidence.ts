export function formatReportConfidence(
  confidence: string,
): string {
  return confidence.trim().toLowerCase() === 'low'
    ? 'Insufficient evidence'
    : confidence
}
