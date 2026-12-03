// ===================
// © AngelaMos | 2026
// routers.tsx
//
// Browser router with lazy-loaded page routes under the
// Shell layout
//
// Defines a createBrowserRouter with Shell as the root
// layout element containing 3 lazy-loaded child routes:
// dashboard (/), threats (/threats), and models (/models).
// Unknown paths redirect to the dashboard via Navigate
// ===================

import { createBrowserRouter, Navigate, type RouteObject } from 'react-router-dom'
import { ROUTES } from '@/config'
import { Shell } from './shell'
import { AuthGuard } from '@/core/auth/auth.guard'

import { RoleGuard } from '@/core/auth/role.guard'
import { RoleHome } from '@/core/auth/role-home'

const routes: RouteObject[] = [
  {
    path: ROUTES.LOGIN,
    lazy: () => import('@/pages/login'),
  },
  {
    path: ROUTES.REGISTER,
    lazy: () => import('@/pages/register'),
  },
  {
    path: '/demo',
    lazy: () => import('@/pages/demo'),
  },
  {
    element: <AuthGuard />,
    children: [
      {
        element: <Shell />,
        children: [
          {
            path: ROUTES.DASHBOARD,
            element: <RoleHome />,
          },
          {
            element: <RoleGuard allowed={['admin']} />,
            children: [
              {
                path: ROUTES.MODELS,
                lazy: () => import('@/pages/models'),
              },
              {
                path: ROUTES.AUDIT,
                lazy: () => import('@/pages/audit'),
              },
              {
                path: ROUTES.USERS,
                lazy: () => import('@/pages/users'),
              },
            ],
          },
          {
            element: <RoleGuard allowed={['admin', 'analyst']} />,
            children: [
              {
                path: ROUTES.THREATS,
                lazy: () => import('@/pages/threats'),
              },
              {
                path: ROUTES.INCIDENTS,
                lazy: () => import('@/pages/incidents'),
              },
              {
                path: ROUTES.PHISHING,
                lazy: () => import('@/pages/phishing'),
              },
              {
                path: '/sources',
                lazy: () => import('@/pages/sources'),
              },
            ],
          },
        ],
      },
    ],
  },
  {
    path: '*',
    element: <Navigate to={ROUTES.DASHBOARD} replace />,
  },
]

export const router = createBrowserRouter(routes)
