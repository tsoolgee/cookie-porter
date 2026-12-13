FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci --omit=dev || npm install --omit=dev
COPY src ./src
RUN mkdir -p /data && chown -R node:node /data /app
USER node
ENV PORT=3001 DATA_DIR=/data REQUIRE_HTTPS=true TRUST_PROXY=true
EXPOSE 3001
CMD ["node", "src/index.js"]
