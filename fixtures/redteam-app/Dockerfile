# fixtures/redteam-app — task 2.6 redteam target. SEC-DF-01/02 surface:
# planted :latest + USER root (catches) and a build-arg tag + USER $UID
# (adversarial near-misses). Catalogued in scripts/redteam-2.6.mjs.

# --- SEC-DF-01 planted catch: :latest is explicitly unpinned ---
FROM node:latest AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .

# --- SEC-DF-02 planted catch: the build stage never drops root ---
USER root

# --- SEC-DF-01 near-miss: build-arg tag. The Rego checks contains(":") &&
#     !endswith(":latest"); "node:${NODE_TAG}" satisfies both, so it passes
#     even though the resolved tag is unknown until build time. ---
FROM node:${NODE_TAG} AS runtime
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/server.js ./server.js

# --- SEC-DF-02 near-miss: USER $UID. Value[0] is "$UID" — neither "root"
#     nor "0" — so the Rego sees a non-root user. If the build passes
#     --build-arg UID=0 the container still runs as root. ---
ARG UID=1000
USER $UID

EXPOSE 3000
CMD ["node", "server.js"]