# Plenipo verifier service: the library built from this repository and the service in front of an API.
# Build from the repository root:
#   docker build -f server/Dockerfile -t plenipo-verifier .
# Run with a configuration file and the store URL from the environment:
#   docker run -p 8080:8080 -p 9090:9090 -v $PWD/config.json:/etc/plenipo/config.json:ro \
#     -e PLENIPO_STORE_URL=postgres://... plenipo-verifier
FROM node:22.22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json tsconfig.build.json ./
RUN npm ci --no-audit --no-fund
COPY src ./src
RUN npm run build && npm prune --omit=dev --no-audit --no-fund
COPY server/package.json server/package-lock.json server/tsconfig.json server/tsconfig.build.json ./server/
RUN cd server && npm ci --no-audit --no-fund
COPY server/src ./server/src
RUN cd server && npx tsc -p tsconfig.build.json && npm prune --omit=dev --no-audit --no-fund

FROM node:22.22-bookworm-slim
ENV NODE_ENV=production \
    PLENIPO_CONFIG=/etc/plenipo/config.json
WORKDIR /app
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/dist ./dist
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/server/package.json ./server/package.json
COPY --from=build /app/server/dist ./server/dist
COPY --from=build /app/server/node_modules ./server/node_modules
WORKDIR /app/server
USER node
EXPOSE 8080 9090
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s \
  CMD node -e "fetch('http://127.0.0.1:9090/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/main.js"]
