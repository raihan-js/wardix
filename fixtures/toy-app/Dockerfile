# Toy app — Phase 0.5 compile target (docs/07 spike 0.5).
# Deliberately BAD: unpinned base image (:latest), no USER instruction.
# The compiled toy profile must FAIL on this, and PASS once fixed
# (see the fixed variant below / the spike harness steps).
FROM node:latest
WORKDIR /app
COPY . .
RUN npm install
CMD ["node", "server.js"]