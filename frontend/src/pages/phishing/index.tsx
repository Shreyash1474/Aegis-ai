import { useState, type FormEvent } from 'react'
import { LuShieldAlert, LuShieldCheck, LuScanSearch } from 'react-icons/lu'
import { usePhishing } from '@/api/hooks/usePhishing'
import { ApiError } from '@/core/api/errors'
import styles from './phishing.module.scss'

export function Component() {
  const [url, setUrl] = useState('')
  const [apiKey, setApiKey] = useState('')
  const analysis = usePhishing()
  const result = analysis.data

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()

    if (analysis.isPending || !url.trim() || !apiKey.trim()) {
      return
    }

    analysis.reset()
    analysis.mutate({
      url: url.trim(),
      apiKey: apiKey.trim(),
    })
  }

  function clearAnalysis() {
    analysis.reset()
    setUrl('')
    setApiKey('')
  }

  const errorMessage = analysis.error instanceof ApiError
    ? analysis.error.getUserMessage()
    : 'Unable to validate the analysis response.'

  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <div className={styles.headerIcon}>
          <LuShieldAlert />
        </div>
        <div>
          <span className={styles.eyebrow}>
            URL THREAT INTELLIGENCE
          </span>
          <h1>Phishing Analyzer</h1>
          <p>
            Identify suspicious URL characteristics
            without visiting the destination.
          </p>
        </div>
      </header>

      <section className={styles.panel}>
        <div className={styles.safeNotice}>
          <LuShieldCheck />
          Offline analysis — submitted URLs are never opened.
        </div>

        <form onSubmit={handleSubmit} className={styles.form}>
          <label htmlFor="phishing-url">
            Suspicious URL
          </label>

          <input
            id="phishing-url"
            type="text"
            placeholder="https://example.com"
            value={url}
            maxLength={2048}
            autoComplete="off"
            spellCheck={false}
            disabled={analysis.isPending}
            required
            onChange={(event) => {
              setUrl(event.target.value)
              analysis.reset()
            }}
          />

          <label htmlFor="phishing-key">
            Application access key
          </label>

          <input
            id="phishing-key"
            type="password"
            value={apiKey}
            autoComplete="off"
            disabled={analysis.isPending}
            required
            onChange={(event) => {
              setApiKey(event.target.value)
              analysis.reset()
            }}
          />

          <small>
            Temporary development authentication.
            Do not submit URLs containing private credentials
            or confidential access tokens.
          </small>

          <div className={styles.actions}>
            <button
              type="submit"
              className={styles.primary}
              disabled={
                analysis.isPending ||
                !url.trim() ||
                !apiKey.trim()
              }
            >
              <LuScanSearch />
              {analysis.isPending
                ? 'Analyzing...'
                : 'Analyze URL'}
            </button>

            <button
              type="button"
              className={styles.secondary}
              disabled={analysis.isPending}
              onClick={clearAnalysis}
            >
              Clear
            </button>
          </div>
        </form>

        {analysis.isError && (
          <div role="alert" className={styles.error}>
            {errorMessage}
          </div>
        )}
      </section>

      {result && (
        <>
          <section className={styles.panel}>
            <span className={styles.eyebrow}>
              RISK ASSESSMENT
            </span>

            <div className={styles.resultGrid}>
              <div
                className={`${styles.score} ${
                  styles[result.severity.toLowerCase()]
                }`}
              >
                <svg viewBox="0 0 140 140">
                  <circle
                    cx="70"
                    cy="70"
                    r="57"
                    fill="none"
                    stroke="#292d37"
                    strokeWidth="9"
                  />
                  <circle
                    cx="70"
                    cy="70"
                    r="57"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="9"
                    strokeLinecap="round"
                    pathLength="100"
                    strokeDasharray={`${result.risk_score} 100`}
                    transform="rotate(-90 70 70)"
                  />
                  <text
                    x="70"
                    y="72"
                    textAnchor="middle"
                    fill="currentColor"
                    fontSize="38"
                    fontWeight="700"
                  >
                    {result.risk_score}
                  </text>
                  <text
                    x="70"
                    y="92"
                    textAnchor="middle"
                    fill="#94a3b8"
                    fontSize="10"
                  >
                    RISK SCORE
                  </text>
                </svg>
              </div>

              <div className={styles.resultDetails}>
                <span
                  className={`${styles.severity} ${
                    styles[result.severity.toLowerCase()]
                  }`}
                >
                  {result.severity} RISK
                </span>

                <small>Analyzed hostname</small>
                <strong>{result.hostname}</strong>

                <small>Analysis method</small>
                <strong>Lexical URL assessment</strong>

                <div className={styles.safeNotice}>
                  <LuShieldCheck />
                  No external network access
                </div>
              </div>
            </div>
          </section>

          <section className={styles.panel}>
            <h2>Detected Indicators</h2>

            {result.indicators.length === 0 && (
              <p className={styles.muted}>
                No configured suspicious indicators detected.
                This does not establish that the URL is safe.
              </p>
            )}

            <div className={styles.indicators}>
              {result.indicators.map((indicator) => (
                <article
                  key={indicator.name}
                  className={styles.indicator}
                >
                  <LuShieldAlert />

                  <div>
                    <strong>
                      {indicator.name.replaceAll('_', ' ')}
                    </strong>
                    <p>{indicator.description}</p>
                  </div>

                  <span>+{indicator.weight}</span>
                </article>
              ))}
            </div>
          </section>


        </>
      )}
    </div>
  )
}

Component.displayName = 'PhishingPage'
