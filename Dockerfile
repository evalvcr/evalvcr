# Dockerfile
# Multi-stage non-root container image for evalvcr CLI (node:22-alpine)

FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS builder

WORKDIR /build

RUN corepack enable

COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/core/package.json packages/core/tsconfig.json packages/core/
COPY packages/scorers/package.json packages/scorers/tsconfig.json packages/scorers/
COPY packages/storage-neon/package.json packages/storage-neon/tsconfig.json packages/storage-neon/
COPY apps/playground/package.json apps/playground/

RUN pnpm install --frozen-lockfile --ignore-scripts

COPY packages/core/src packages/core/src/
COPY packages/core/schemas packages/core/schemas/
COPY packages/scorers/src packages/scorers/src/
COPY packages/storage-neon/src packages/storage-neon/src/

RUN pnpm --filter evalvcr --filter @evalvcr/scorers --filter @evalvcr/storage-neon build

FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS runtime

LABEL org.opencontainers.image.title="evalvcr"
LABEL org.opencontainers.image.description="Local-first AI-agent & MCP evaluation and deterministic VCR cassette testing suite"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.source="https://github.com/evalvcr/evalvcr"
LABEL org.opencontainers.image.documentation="https://evalvcr.mintlify.site"
LABEL org.opencontainers.image.url="https://evalvcr.vercel.app"

RUN addgroup -S evalvcr && adduser -S -G evalvcr evalvcr

WORKDIR /app

COPY --from=builder /build/package.json ./
COPY --from=builder /build/pnpm-workspace.yaml ./
COPY --from=builder /build/packages/core/package.json ./packages/core/package.json
COPY --from=builder /build/packages/core/dist ./packages/core/dist
COPY --from=builder /build/packages/core/schemas ./packages/core/schemas
COPY --from=builder /build/packages/scorers/package.json ./packages/scorers/package.json
COPY --from=builder /build/packages/scorers/dist ./packages/scorers/dist
COPY --from=builder /build/packages/storage-neon/package.json ./packages/storage-neon/package.json
COPY --from=builder /build/packages/storage-neon/dist ./packages/storage-neon/dist

RUN ln -s /app/packages/core/dist/cli.js /usr/local/bin/evalvcr && \
    chmod +x /app/packages/core/dist/cli.js && \
    mkdir -p /app/node_modules/@evalvcr /node_modules/@evalvcr /workspace && \
    ln -s /app/packages/core /app/node_modules/evalvcr && \
    ln -s /app/packages/scorers /app/node_modules/@evalvcr/scorers && \
    ln -s /app/packages/storage-neon /app/node_modules/@evalvcr/storage-neon && \
    ln -s /app/packages/core /node_modules/evalvcr && \
    ln -s /app/packages/scorers /node_modules/@evalvcr/scorers && \
    ln -s /app/packages/storage-neon /node_modules/@evalvcr/storage-neon && \
    find /app/packages -type f \( -name "*.map" -o -name "*.d.ts" \) -delete && \
    chown -R evalvcr:evalvcr /workspace

USER evalvcr
WORKDIR /workspace

ENV NODE_ENV=production
ENV NODE_PATH=/app/node_modules
ENV EVALVCR_STORAGE_DIR=/tmp/.evalvcr

ENTRYPOINT ["node", "/app/packages/core/dist/cli.js"]
CMD ["--help"]
