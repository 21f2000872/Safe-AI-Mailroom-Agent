FROM node:22-bookworm-slim

WORKDIR /app

COPY package.json server.js ./

RUN mkdir -p /var/data \
    && chown -R node:node /app /var/data

USER node

ENV NODE_ENV=production
ENV STATE_DB_PATH=/var/data/mailroom-agent.sqlite

EXPOSE 3000

CMD ["node", "server.js"]
