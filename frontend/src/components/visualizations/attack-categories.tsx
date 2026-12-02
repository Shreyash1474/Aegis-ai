import styles from './attack-categories.module.scss'

interface AttackCategoriesProps {
  categories: { category: string; count: number }[]
  total: number
  timeRange: string
}

const labels: Record<string, string> = {
  SQL_INJECTION: 'SQL Injection',
  XSS: 'Cross-Site Scripting',
  PATH_TRAVERSAL: 'Path Traversal',
  COMMAND_INJECTION: 'Command Injection',
  HTTP_DOS: 'HTTP Denial of Service',
  HTTP_DDOS: 'Distributed HTTP Flood',
  SUSPICIOUS_BOT: 'Suspicious Bot Activity',
  BRUTE_FORCE: 'Brute Force',
  CREDENTIAL_STUFFING: 'Credential Stuffing',
  HIGH_ERROR_RATE: 'High Error Rate',
  RATE_ANOMALY: 'Rate Anomaly',
  SCANNER_UA: 'Scanner Signature',
  LOG4SHELL: 'Log4Shell',
  XXE_INJECTION: 'XXE Injection',
  FILE_INCLUSION: 'File Inclusion',
  SSRF: 'Server-Side Request Forgery',
  CRLF_INJECTION: 'CRLF Injection',
  OPEN_REDIRECT: 'Open Redirect',
  DOUBLE_ENCODING: 'Double Encoding',
}

export function AttackCategories({
  categories,
  total,
  timeRange,
}: AttackCategoriesProps) {
  const ranked = [...categories].sort(
    (a, b) => b.count - a.count,
  )

  return (
    <section className={styles.panel}>
      <header className={styles.header}>
        <div>
          <span className={styles.eyebrow}>
            BEHAVIORAL INTELLIGENCE
          </span>
          <h2>Attack Categories</h2>
        </div>
        <span className={styles.range}>{timeRange}</span>
      </header>

      <div className={styles.summary}>
        <div>
          <strong>{categories.length}</strong>
          <span>Matched categories</span>
        </div>
        <div>
          <strong>{total.toLocaleString()}</strong>
          <span>Stored events</span>
        </div>
      </div>

      <div className={styles.categories}>
        {ranked.length === 0 && (
          <p className={styles.empty}>
            No matched detection categories in this time range.
          </p>
        )}

        {ranked.map(({ category, count }) => {
          const percentage = total > 0
            ? Math.min(100, count / total * 100)
            : 0

          return (
            <div key={category} className={styles.item}>
              <div className={styles.label}>
                <span>
                  {labels[category] ??
                    category.replaceAll('_', ' ')}
                </span>
                <strong>{count.toLocaleString()}</strong>
              </div>

              <div
                className={styles.track}
                role="meter"
                aria-label={labels[category] ?? category}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={percentage}
              >
                <div
                  className={styles.fill}
                  style={{ width: `${percentage}%` }}
                />
              </div>

              <span className={styles.percentage}>
                {percentage.toFixed(1)}% of stored events
              </span>
            </div>
          )
        })}
      </div>

      <footer className={styles.footer}>
        Categories may overlap and include test-tagged events.
        Counts represent matched detection indicators,
        not confirmed attacks.
      </footer>
    </section>
  )
}
