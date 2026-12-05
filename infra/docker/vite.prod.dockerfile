# ©AngelaMos | 2026
# vite.prod.dockerfile
#
# Multi-stage production Dockerfile for the Vite frontend
#
# Builder stage: node:24-alpine with corepack pnpm, runs
# frozen-lockfile install and pnpm build to produce the
# dist output. Runtime stage: nginx:alpine, removes the
# default config, copies aegis.conf and the built assets
# to the nginx html root. Includes a HEALTHCHECK on /health.
# Connects to compose.yml, infra/nginx/aegis.conf

FROM node:25-alpine AS builder

RUN npm install -g pnpm@10.29.1

WORKDIR /app

COPY frontend/package.json frontend/pnpm-lock.yaml* frontend/pnpm-workspace.yaml* ./
RUN pnpm install --frozen-lockfile

COPY frontend/ .
RUN pnpm build

FROM nginx:alpine

RUN rm /etc/nginx/conf.d/default.conf \
    && rm -f /var/log/nginx/access.log /var/log/nginx/error.log \
    && touch /var/log/nginx/access.log /var/log/nginx/error.log \
    && chmod 644 /var/log/nginx/access.log /var/log/nginx/error.log

COPY infra/nginx/aegis.conf /etc/nginx/conf.d/aegis.conf
COPY --from=builder /app/dist /usr/share/nginx/html

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://localhost/health || exit 1

CMD ["nginx", "-g", "daemon off;"]
