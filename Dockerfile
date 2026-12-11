# Polygraph live site + hosted MCP. Runs compiled JS as a non-root user.
FROM node:22-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
COPY bin ./bin
COPY scripts ./scripts
COPY examples ./examples
COPY sandbox ./sandbox
COPY fixtures ./fixtures
COPY web ./web
COPY docs/benchmark.json docs/benchmark-wellknown.json docs/benchmark-wellknown-v1.json docs/benchmark-external.json docs/benchmark-deep.json ./docs/
RUN npm run build && npm prune --omit=dev

FROM node:22-slim
ENV NODE_ENV=production PORT=8080 POLYGRAPH_MAX_LIVE=3
WORKDIR /app
COPY --from=build /app/package.json ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY --from=build /app/sandbox ./sandbox
COPY --from=build /app/fixtures ./fixtures
COPY --from=build /app/web ./web
RUN useradd --system --uid 10001 --home /app polygraph && chown -R polygraph /app
USER polygraph
EXPOSE 8080
CMD ["node", "dist/src/web/server.js"]
