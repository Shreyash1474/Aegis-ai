import { useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  LuServer,
  LuRefreshCw,
  LuShieldCheck,
  LuCopy,
  LuPlus,
  LuDownload,
  LuTerminal,
} from 'react-icons/lu'

import {
  useSources,
  createSource,
  rotateSource,
  revokeSource,
} from '@/api/hooks/useSources'

import type {
  DataSource,
  SourceCredential,
} from '@/api/types/sources.types'

import { useAuthStore } from '@/core/auth/auth.store'

import styles from './sources.module.scss'

function sourceStatus(source: DataSource) {
  if (!source.is_active) {
    return 'Disconnected'
  }

  if (!source.last_seen_at) {
    return 'Awaiting logs'
  }

  const age =
    Date.now() - new Date(source.last_seen_at).getTime()

  return age < 120000
    ? 'Recent contact'
    : 'No recent contact'
}

export function Component() {
  const user = useAuthStore((state) => state.user)
  const queryClient = useQueryClient()
  const sources = useSources()

  const [name, setName] = useState('')
  const [hostname, setHostname] = useState('')
  const [sourceType, setSourceType] =
    useState<'nginx' | 'custom'>('nginx')

  const [showForm, setShowForm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)

  const [credential, setCredential] =
    useState<SourceCredential | null>(null)

  const [confirmation, setConfirmation] = useState<{
    source: DataSource
    action: 'rotate' | 'revoke'
  } | null>(null)

  const inventory = sources.isError
    ? []
    : sources.data?.sources ?? []

  const receiving = inventory.filter(
    (source) => sourceStatus(source) === 'Recent contact',
  ).length

  const disconnected = inventory.filter(
    (source) => !source.is_active,
  ).length

  async function refresh() {
    await queryClient.invalidateQueries({
      queryKey: ['sources', user?.id],
    })
  }

  async function register(event: FormEvent) {
    event.preventDefault()

    if (busy || credential) return

    setBusy(true)
    setError('')

    try {
      const result = await createSource({
        name: name.trim(),
        hostname: hostname.trim(),
        source_type: sourceType,
      })

      if (
        useAuthStore.getState().user?.id !== user?.id
      ) return

      setCredential(result)
      setCopied(false)
      setShowForm(false)
      setName('')
      setHostname('')
      await refresh()
    } catch {
      setError(
        'Registration failed. Refresh the inventory before retrying.',
      )
    } finally {
      setBusy(false)
    }
  }

  async function confirmAction() {
    if (!confirmation || busy || credential) return

    setBusy(true)
    setError('')

    try {
      if (confirmation.action === 'rotate') {
        const result = await rotateSource(
          confirmation.source.id,
        )

        if (
          useAuthStore.getState().user?.id !== user?.id
        ) return

        setCredential(result)
        setCopied(false)
      } else {
        await revokeSource(confirmation.source.id)
      }

      setConfirmation(null)
      await refresh()
    } catch {
      setError(
        'Infrastructure update failed. Refresh before retrying.',
      )
    } finally {
      setBusy(false)
    }
  }

  async function copyCredential() {
    if (!credential) return

    try {
      await navigator.clipboard.writeText(
        credential.integration_key,
      )
      setCopied(true)
    } catch {
      setError('Clipboard unavailable. Copy the key manually.')
    }
  }

  return (
    <div className={styles.page}>
      <section className={styles.hero}>
        <div className={styles.heroIcon}>
          <LuServer />
        </div>

        <div className={styles.heroText}>
          <span>INFRASTRUCTURE MANAGEMENT</span>
          <h2>Data Sources</h2>
          <p>
            Connect authorized infrastructure to your
            private AEGIS-AI monitoring workspace.
          </p>
        </div>

        <button
          disabled={busy || !!credential || !!confirmation}
          onClick={() => {
            setError('')
            setShowForm(!showForm)
          }}
        >
          <LuPlus /> Connect source
        </button>
      </section>

      <section className={styles.metrics}>
        <article>
          <span>Registered sources</span>
          <strong>{sources.isError || sources.isPending
            ? '—' : inventory.length}</strong>
        </article>
        <article>
          <span>Recent contact</span>
          <strong>{sources.isError || sources.isPending
            ? '—' : receiving}</strong>
        </article>
        <article>
          <span>Disconnected</span>
          <strong>{sources.isError || sources.isPending
            ? '—' : disconnected}</strong>
        </article>
      </section>

      {error && (
        <p className={styles.error} role="alert">
          {error}
        </p>
      )}

      {showForm && !credential && (
        <form
          className={styles.panel}
          onSubmit={register}
        >
          <h3>Register infrastructure</h3>

          <label>
            Infrastructure name
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Production Website"
              minLength={2}
              maxLength={120}
              required
            />
          </label>

          <label>
            Hostname or IP address
            <input
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="example.com"
              maxLength={253}
              required
            />
          </label>

          <label>
            Server type
            <select
              value={sourceType}
              onChange={(e) =>
                setSourceType(
                  e.target.value === 'custom'
                    ? 'custom' : 'nginx'
                )
              }
            >
              <option value="nginx">NGINX</option>
              <option value="custom">Custom HTTP logs</option>
            </select>
          </label>

          <p className={styles.notice}>
            Only connect systems you own or have
            explicit permission to monitor.
            Registering a hostname does not grant
            AEGIS-AI access to that server.
          </p>

          <div className={styles.actions}>
            <button
              type="button"
              disabled={busy}
              onClick={() => setShowForm(false)}
            >
              Cancel
            </button>

            <button type="submit" disabled={busy}>
              {busy ? 'Registering...' : 'Generate integration key'}
            </button>
          </div>
        </form>
      )}

      {credential && (
        <section className={styles.panel}>
          <h3>Integration credential</h3>
          <p>{credential.source.name}</p>

          <p className={styles.notice}>
            Save this key securely. It is displayed only
            when issued. Never commit it to GitHub or
            share it publicly.
          </p>

          <input
            aria-label="Integration key"
            readOnly
            value={credential.integration_key}
            autoComplete="off"
            spellCheck={false}
          />

          <div className={styles.actions}>
            <button onClick={() => void copyCredential()}>
              <LuCopy />
              {copied ? 'Copied' : 'Copy key'}
            </button>

            <button onClick={() => {
              setCredential(null)
              setCopied(false)
              setError('')
            }}>
              Dismiss key
            </button>
          </div>

          <p className={styles.notice}>
            Use the connector setup instructions below.
            Enter your integration key only when prompted.
          </p>
        </section>
      )}

      {confirmation && (
        <section className={styles.panel}>
          <h3>
            {confirmation.action === 'revoke'
              ? 'Disconnect infrastructure?'
              : 'Issue a new integration key?'}
          </h3>

          <p>{confirmation.source.name}</p>

          <p className={styles.notice}>
            The previous credential will stop working.
            Historical threat evidence will be retained.
          </p>

          <div className={styles.actions}>
            <button
              disabled={busy}
              onClick={() => setConfirmation(null)}
            >
              Cancel
            </button>

            <button
              disabled={busy}
              onClick={() => void confirmAction()}
            >
              {busy ? 'Updating...' : 'Confirm'}
            </button>
          </div>
        </section>
      )}

      <section className={styles.panel}>
        <div className={styles.heading}>
          <h3><LuTerminal /> Connector setup</h3>

          <a
            className={styles.download}
            href="/connectors/aegis_connector.py"
            download="aegis_connector.py"
          >
            <LuDownload /> Download connector
          </a>
        </div>

        <div className={styles.connectorSetup}>
          <h4>01 — Register infrastructure</h4>
          <p>
            Connect an authorized source and securely save
            its integration key.
          </p>

          <h4>02 — Install the connector</h4>
          <p>
            Download the Python connector and transfer it
            to your monitored server. Python 3 is required.
            No additional packages are needed.
          </p>

          <h4>03 — Start monitoring</h4>
          <p>
            Run this command on the monitored server.
            Replace the log path with your readable
            HTTP access-log file.
          </p>

          <pre>{[
            'python3 aegis_connector.py',
            '  --endpoint ' + window.location.origin +
              '/api/ingest/connector',
            '  --log-file /var/log/nginx/access.log',
          ].join(' ')}
          </pre>

          <p>
            Enter your integration key when prompted.
            The connector monitors newly appended logs
            while it remains running.
          </p>

          <h4>04 — Verify the connection</h4>
          <p>
            Refresh the infrastructure inventory after
            sending logs. Recent contact indicates
            authenticated connector activity.
          </p>

          <p className={styles.notice}>
            HTTPS is required for remote connections.
            Localhost HTTP is supported for development only.
            A localhost endpoint works only on the machine
            hosting AEGIS-AI.
          </p>

          <p className={styles.notice}>
            Use only authorized log files. Avoid transmitting
            credentials or sensitive personal information.
            Disconnect or rotate the integration key
            to invalidate an existing credential.
          </p>
        </div>
      </section>

      <section className={styles.panel}>
        <div className={styles.heading}>
          <h3>Infrastructure inventory</h3>

          <button
            disabled={sources.isFetching || busy}
            onClick={() => void sources.refetch()}
          >
            <LuRefreshCw /> Refresh
          </button>
        </div>

        {sources.isPending && <p>Loading infrastructure...</p>}

        {sources.isError && (
          <p className={styles.error}>
            Unable to retrieve infrastructure.
            Refresh to retry.
          </p>
        )}

        {!sources.isPending &&
          !sources.isError &&
          inventory.length === 0 && (
            <div className={styles.empty}>
              <LuServer />
              <h3>No infrastructure connected</h3>
              <p>
                Register your first authorized server
                to begin monitoring.
              </p>
            </div>
          )}

        {inventory.map((source) => {
          const status = sourceStatus(source)

          return (
            <article
              key={source.id}
              className={styles.source}
            >
              <div className={styles.heading}>
                <div>
                  <h3>{source.name}</h3>
                  <p>
                    {source.hostname} ·
                    {' '}{source.source_type.toUpperCase()}
                  </p>
                </div>

                <span
                  className={
                    status === 'Recent contact'
                      ? styles.online
                      : styles.status
                  }
                >
                  {status}
                </span>
              </div>

              <p className={styles.notice}>
                Last contact: {source.last_seen_at
                  ? new Date(
                      source.last_seen_at
                    ).toLocaleString()
                  : 'Never'}
              </p>

              <div className={styles.actions}>
                <button
                  disabled={
                    busy || !!credential ||
                    !!confirmation || showForm
                  }
                  onClick={() => setConfirmation({
                    source,
                    action: 'rotate',
                  })}
                >
                  {source.is_active
                    ? 'Rotate key' : 'Reconnect'}
                </button>

                {source.is_active && (
                  <button
                    className={styles.danger}
                    disabled={
                      busy || !!credential ||
                      !!confirmation || showForm
                    }
                    onClick={() => setConfirmation({
                      source,
                      action: 'revoke',
                    })}
                  >
                    Disconnect
                  </button>
                )}
              </div>
            </article>
          )
        })}
      </section>

      <p className={styles.notice}>
        <LuShieldCheck /> Infrastructure credentials
        are scoped to your workspace. Contact status
        does not guarantee server availability.
      </p>
    </div>
  )
}

Component.displayName = 'DataSourcesPage'
