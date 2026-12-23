# Fixed variant — the compiled toy profile must PASS this (no TOY-DF findings).
# Built-in trivy checks (DS-*) may still flag e.g. missing HEALTHCHECK; the
# spike criterion is that the COMPILED profile checks come back clean.
FROM node:22-bookworm-slim
WORKDIR /app
COPY . .
RUN npm install
USER node
CMD ["node", "server.js"]