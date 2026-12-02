import { useState } from 'react'
import {
  useQuery,
  useMutation,
  useQueryClient,
} from '@tanstack/react-query'
import { LuShieldCheck, LuUsers, LuRefreshCw } from 'react-icons/lu'
import { z } from 'zod'
import { apiClient } from '@/core/api/api.config'
import { useAuthStore } from '@/core/auth/auth.store'
import styles from '../audit/audit.module.scss'

const UserSchema = z.object({
  id: z.string().uuid(),
  username: z.string(),
  full_name: z.string().nullable(),
  email: z.string().nullable(),
  role: z.enum(['admin', 'analyst', 'demo']),
  is_active: z.boolean(),
  email_verified: z.boolean(),
  created_at: z.string(),
})

const UserListSchema = z.object({
  users: z.array(UserSchema),
  total: z.number().int().nonnegative(),
  limit: z.number(),
  offset: z.number(),
})

type Account = z.infer<typeof UserSchema>

const PAGE_SIZE = 25

export function Component() {
  const actor = useAuthStore((state) => state.user)
  const queryClient = useQueryClient()
  const [offset, setOffset] = useState(0)
  const [selected, setSelected] = useState<Account | null>(null)

  const accounts = useQuery({
    queryKey: ['users', actor?.id, offset],
    enabled: actor?.role === 'admin',
    queryFn: async ({ signal }) => {
      const { data } = await apiClient.get('/users', {
        params: { limit: PAGE_SIZE, offset },
        signal,
      })

      return UserListSchema.parse(data)
    },
    retry: false,
    gcTime: 0,
    staleTime: 10000,
  })

  const changeStatus = useMutation({
    mutationFn: async (account: Account) => {
      const action = account.is_active
        ? 'deactivate'
        : 'activate'

      const { data } = await apiClient.post(
        `/users/${account.id}/${action}`,
      )

      return UserSchema.parse(data)
    },
    onSuccess: async () => {
      setSelected(null)

      await queryClient.invalidateQueries({
        queryKey: ['users', actor?.id],
      })

      await queryClient.invalidateQueries({
        queryKey: ['audit', actor?.id],
      })
    },
  })

  const data = accounts.isError
    ? undefined
    : accounts.data

  return (
    <div className={styles.page}>
      <section className={styles.hero}>
        <div className={styles.heroIcon}>
          <LuUsers />
        </div>

        <div className={styles.heroText}>
          <span className={styles.eyebrow}>
            IDENTITY & ACCESS MANAGEMENT
          </span>
          <h2>User Management</h2>
          <p>
            Review registered accounts and control
            access to the AEGIS-AI platform.
          </p>
        </div>

        <button
          type="button"
          className={styles.refreshButton}
          disabled={accounts.isFetching || changeStatus.isPending}
          onClick={() => void accounts.refetch()}
        >
          <LuRefreshCw />
          Refresh
        </button>
      </section>

      <section className={styles.panel}>
        <div className={styles.panelHeading}>
          <div>
            <h3>Platform Accounts</h3>
            <p>
              {data ? `${data.total} registered accounts` : 'Account directory'}
            </p>
          </div>

          <span className={styles.protected}>
            <LuShieldCheck />
            ADMINISTRATOR ONLY
          </span>
        </div>

        {accounts.isError && (
          <p className={styles.error} role="alert">
            Unable to retrieve accounts. Refresh to retry.
          </p>
        )}

        {selected && (
          <div className={styles.protectionBody}>
            <h3>
              {selected.is_active ? 'Deactivate' : 'Activate'} account?
            </h3>

            <p className={styles.notice}>
              Confirm the access change for {selected.username}.
            </p>

            {changeStatus.isError && (
              <p className={styles.error} role="alert">
                Account update failed. Refresh before retrying.
              </p>
            )}

            <div className={styles.pagination}>
              <button
                type="button"
                disabled={changeStatus.isPending}
                onClick={() => {
                  setSelected(null)
                  changeStatus.reset()
                }}
              >
                Cancel
              </button>

              <button
                type="button"
                className={styles.refreshButton}
                disabled={changeStatus.isPending}
                onClick={() => changeStatus.mutate(selected)}
              >
                {changeStatus.isPending
                  ? 'Updating...'
                  : 'Confirm access change'}
              </button>
            </div>
          </div>
        )}

        <div className={styles.tableWrapper}>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Account</th>
                <th>Email</th>
                <th>Role</th>
                <th>Access status</th>
                <th>Registered</th>
                <th>Action</th>
              </tr>
            </thead>

            <tbody>
              {data?.users.map((account) => (
                <tr key={account.id}>
                  <td>
                    <strong>{account.username}</strong>
                    <small>{account.full_name ?? 'Local account'}</small>
                  </td>

                  <td>
                    {account.email ?? 'Not provided'}
                    <small>
                      {account.email_verified
                        ? 'Verified'
                        : 'Unverified'}
                    </small>
                  </td>

                  <td>{account.role.toUpperCase()}</td>

                  <td>
                    <span
                      className={`${styles.badge} ${
                        account.is_active
                          ? styles.success
                          : styles.denied
                      }`}
                    >
                      {account.is_active ? 'ACTIVE' : 'INACTIVE'}
                    </span>
                  </td>

                  <td className={styles.timestamp}>
                    {new Date(account.created_at).toLocaleDateString()}
                  </td>

                  <td>
                    {account.role === 'analyst' ? (
                      <button
                        type="button"
                        disabled={
                          changeStatus.isPending ||
                          selected !== null
                        }
                        onClick={() => {
                          changeStatus.reset()
                          setSelected(account)
                        }}
                      >
                        {account.is_active
                          ? 'Deactivate'
                          : 'Activate'}
                      </button>
                    ) : (
                      <span className={styles.protected}>
                        PROTECTED
                      </span>
                    )}
                  </td>
                </tr>
              ))}

              {!data?.users.length && (
                <tr>
                  <td colSpan={6} className={styles.empty}>
                    {accounts.isPending
                      ? 'Loading accounts...'
                      : accounts.isError
                        ? 'Account directory unavailable'
                        : 'No accounts found'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className={styles.pagination}>
          <span>
            {data && data.total > 0
              ? `${offset + 1}–${offset + data.users.length} of ${data.total}`
              : 'No accounts to display'}
          </span>

          <div>
            <button
              type="button"
              disabled={offset === 0 || accounts.isFetching || selected !== null}
              onClick={() => setOffset((value) => Math.max(0, value - PAGE_SIZE))}
            >
              Previous
            </button>

            <button
              type="button"
              disabled={
                !data ||
                offset + PAGE_SIZE >= data.total ||
                offset + PAGE_SIZE > 10000 ||
                accounts.isFetching ||
                selected !== null
              }
              onClick={() => setOffset((value) => value + PAGE_SIZE)}
            >
              Next
            </button>
          </div>
        </div>
      </section>

      <p className={styles.notice}>
        <LuShieldCheck />
        Account approval grants platform access but does
        not verify ownership of an email address.
        Administrator accounts are protected.
      </p>
    </div>
  )
}

Component.displayName = 'UserManagementPage'
