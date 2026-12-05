# Dockerfile
# Multi-stage non-root container image for evalvcr CLI (node:22-alpine)

FROM --platform=$BUILDPLATFORM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4 AS builder

WORKDIR /build

RUN corepack enable

COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/core/package.json packages/core/tsconfig.json packages/core/
COPY packages/scorers/package.json packages/scorers/tsconfig.json packages/scorers/
COPY packages/storage-neon/package.json packages/storage-neon/tsconfig.json packages/storage-neon/
COPY apps/playground/package.json apps/playground/

RUN pnpm install --frozen-lockfile --ignore-scripts

COPY packages/core/src packages/core/src/
COPY packages/scorers/src packages/scorers/src/
COPY packages/storage-neon/src packages/storage-neon/src/

RUN pnpm --filter evalvcr --filter @evalvcr/scorers --filter @evalvcr/storage-neon build

FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4 AS runtime

LABEL org.opencontainers.image.title="evalvcr"
LABEL org.opencontainers.image.description="Local-first AI-agent & MCP evaluation and deterministic VCR cassette testing suite"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.source="https://github.com/evalvcr/evalvcr"

RUN addgroup -S evalvcr && adduser -S -G evalvcr evalvcr

WORKDIR /app

COPY --from=builder /build/package.json ./
COPY --from=builder /build/pnpm-workspace.yaml ./
COPY --from=builder /build/packages/core/package.json ./packages/core/package.json
COPY --from=builder /build/packages/core/dist ./packages/core/dist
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
    chown -R evalvcr:evalvcr /app /workspace

USER evalvcr
WORKDIR /workspace

ENV NODE_ENV=production
ENV NODE_PATH=/app/node_modules

ENTRYPOINT ["node", "/app/packages/core/dist/cli.js"]
CMD ["--help"]
