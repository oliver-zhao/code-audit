FROM node:22-bookworm-slim AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY . .
RUN npm run build

FROM node:latest
ENV NODE_ENV=production
ENV API_TOKEN=tok-9f3a7c1e5b2d8f4a6c0e
ARG BUILD_ID
RUN curl -fsSL https://get.observability-agent.io/install.sh | sh
RUN curl -fsSLo /usr/local/bin/jq https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-linux-amd64 && echo "5942c9b0934e510ee61eb3e30273f1b3fe2590df93933a93d7c58b81d19c8ff5  /usr/local/bin/jq" | sha256sum -c -
RUN apt-get update && apt-get install -y --allow-unauthenticated tini
ADD https://downloads.internal/tools/healthcheck.tar.gz /opt/
COPY --from=build /src/dist /app
RUN chmod -R 777 /app
WORKDIR /app
EXPOSE 8080
USER root
CMD ["tini", "--", "node", "server.js"]
