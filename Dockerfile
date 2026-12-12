FROM node:20-bookworm-slim

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY server.js ./
COPY lib ./lib
COPY public ./public
COPY config/.env.example ./config/.env.example
COPY scripts/integrity.cjs ./scripts/integrity.cjs

ENV NODE_ENV=production
EXPOSE 3000

CMD ["node", "server.js"]
