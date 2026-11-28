# ©AngelaMos | 2026
# vite.dev.dockerfile
#
# Development Dockerfile for the Vite frontend with hot
# reload
#
#  Uses a Node.js Alpine base image with pnpm installed via npm.
# Copies package.json, runs pnpm install, copies the
# frontend source, and starts the Vite dev server on port
# 5173. Source code is bind-mounted from the host in
# dev.compose.yml for HMR. Connects to dev.compose.yml

FROM node:25-alpine

RUN npm install -g pnpm@10.29.1

WORKDIR /app

COPY frontend/package.json frontend/pnpm-lock.yaml* frontend/pnpm-workspace.yaml* ./
RUN pnpm install

COPY frontend/ .

EXPOSE 5173

CMD ["pnpm", "dev"]
