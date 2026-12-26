FROM node:24-alpine

WORKDIR /app

RUN addgroup -S sprite && adduser -S sprite -G sprite \
  && mkdir -p /data/sprite-state \
  && chown -R sprite:sprite /app /data/sprite-state

COPY package.json ./
COPY src ./src
COPY sprite.connectors.json ./

USER sprite

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8080 \
    SPRITE_STATE_DIR=/data/sprite-state \
    SPRITES_GATEWAY_URL=http://sprite.internal/v1/gateway

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 8080) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "src/server.js"]
