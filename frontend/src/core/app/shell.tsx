// ===================
// © AngelaMos | 2026
// shell.tsx
//
// Root application shell with sidebar navigation, header,
// and content outlet
//
// Renders a collapsible sidebar with NavLink items
// (Dashboard, Threats, Models), a mobile hamburger menu
// toggle with overlay dismiss, a header showing the current
// page title, and a main content area wrapped in
// ErrorBoundary and Suspense. Sidebar collapsed state
// persists via the Zustand UIStore. ShellErrorFallback
// displays caught errors and ShellLoading shows a loading
// placeholder during lazy route resolution
// ===================

import { Suspense } from 'react'
import { AccountMenu } from '@/core/auth/account-menu'
import { useAuthStore } from '@/core/auth/auth.store'
import { useAlerts } from '@/api/hooks/useAlerts'
import { ErrorBoundary } from 'react-error-boundary'
import {
  LuChevronLeft,
  LuChevronRight,
  LuCpu,
  LuLayoutDashboard,
  LuMenu,
  LuShield,
  LuShieldAlert,
  LuScanSearch,
  LuShieldCheck,
  LuUsers,
  LuCodeXml,
  LuGithub,
  LuServer,
} from 'react-icons/lu'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { ROUTES } from '@/config'
import { useUIStore } from '@/core/lib'
import styles from './shell.module.scss'

const NAV_ITEMS = [
  { path: ROUTES.DASHBOARD, label: 'Overview', icon: LuLayoutDashboard },
  { path: ROUTES.THREATS, label: 'Threats', icon: LuShield },
  { path: ROUTES.INCIDENTS, label: 'Incidents', icon: LuShieldAlert },
  { path: ROUTES.PHISHING, label: 'Phishing Intelligence', icon: LuScanSearch },
  { path: ROUTES.MODELS, label: 'ML Models', icon: LuCpu },
  { path: ROUTES.AUDIT, label: 'Security Audit Logs', icon: LuShieldCheck },
  { path: '/sources', label: 'Data Sources', icon: LuServer },
  { path: ROUTES.USERS, label: 'User Management', icon: LuUsers },
]

function ShellErrorFallback({ error }: { error: unknown }): React.ReactElement {
  const message = error instanceof Error ? error.message : String(error)
  return (
    <div className={styles.error}>
      <h2>Something went wrong</h2>
      <pre>{message}</pre>
    </div>
  )
}

function ShellLoading(): React.ReactElement {
  return <div className={styles.loading}>Loading...</div>
}

function getPageTitle(pathname: string): string {
  const item = NAV_ITEMS.find((i) => i.path === pathname)
  return item?.label ?? 'Dashboard'
}

function WorkspaceAlertConnection() {
  useAlerts()
  return null
}

export function Shell(): React.ReactElement {
  const role = useAuthStore((state) => state.user?.role)
  const userId = useAuthStore((state) => state.user?.id)

  const visibleNavItems = NAV_ITEMS.filter((item) => {
    if (role === 'admin') return true
    if (item.path === ROUTES.DASHBOARD) return true

    return role === 'analyst' && (
      item.path === ROUTES.THREATS ||
      item.path === ROUTES.INCIDENTS ||
      item.path === ROUTES.PHISHING ||
      item.path === '/sources'
    )
  })
  const location = useLocation()
  const { sidebarOpen, sidebarCollapsed, toggleSidebar, toggleSidebarCollapsed } =
    useUIStore()

  const pageTitle = getPageTitle(location.pathname)

  return (
    <div className={styles.shell}>
      {(role === 'admin' || role === 'analyst') && <WorkspaceAlertConnection />}
      <aside
        className={`${styles.sidebar} ${sidebarOpen ? styles.open : ''} ${sidebarCollapsed ? styles.collapsed : ''}`}
      >
        <div className={styles.sidebarHeader}>
          <div className={styles.brand}>
            <div className={styles.brandMark}>
              <LuShieldCheck aria-hidden="true" />
            </div>
            <div className={styles.brandText}>
              <span className={styles.logo}>AEGIS-AI</span>
              <span className={styles.brandSubtitle}>
                AI THREAT DETECTION
              </span>
            </div>
          </div>
          <button
            type="button"
            className={styles.collapseBtn}
            onClick={toggleSidebarCollapsed}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {sidebarCollapsed ? <LuChevronRight /> : <LuChevronLeft />}
          </button>
        </div>

        <nav className={styles.nav} aria-label="Main navigation">
          <span className={styles.navSection}>OPERATIONS</span>
          {visibleNavItems.map((item) => (
            <NavLink
              key={item.path}
              aria-label={item.label}
              to={item.path}
              className={({ isActive }) =>
                `${styles.navItem} ${isActive ? styles.active : ''}`
              }
              onClick={() => sidebarOpen && toggleSidebar()}
            >
              <item.icon className={styles.navIcon} />
              <span className={styles.navLabel}>{item.label}</span>
            </NavLink>
          ))}
        </nav>
        <div className={styles.platformFooter}>
          <a
            className={styles.creditCard}
            href="https://github.com/Shreyash1474"
            target="_blank"
            rel="noopener noreferrer"
            aria-label="Shreyash Dubey on GitHub"
          >
            <span className={styles.creditIcon}>
              <LuCodeXml />
            </span>
            <span className={styles.creditText}>
              <small>Developed by</small>
              <strong>Shreyash Dubey</strong>
            </span>
            <LuGithub className={styles.creditGithub} />
          </a>
        </div>
      </aside>

      {sidebarOpen && (
        <button
          type="button"
          className={styles.overlay}
          onClick={toggleSidebar}
          onKeyDown={(e) => e.key === 'Escape' && toggleSidebar()}
          aria-label="Close sidebar"
        />
      )}

      <div
        className={`${styles.main} ${sidebarCollapsed ? styles.collapsed : ''}`}
      >
        <header className={styles.header}>
          <div className={styles.headerLeft}>
            <button
              type="button"
              className={styles.menuBtn}
              onClick={toggleSidebar}
              aria-label="Toggle menu"
            >
              <LuMenu />
            </button>
            <div className={styles.headerTitle}>
              <span className={styles.headerEyebrow}>
                COMMAND CENTER
              </span>
              <h1 className={styles.pageTitle}>{pageTitle}</h1>
            </div>
          </div>
          <AccountMenu />
        </header>

        <main className={styles.content}>
          <ErrorBoundary FallbackComponent={ShellErrorFallback}>
            <Suspense fallback={<ShellLoading />}>
              <Outlet key={userId + ':' + role} />
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>
    </div>
  )
}
