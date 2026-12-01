# Small, non-root container. No dependencies to install.
FROM node:22-alpine

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000 \
    DATA_DIR=/data

WORKDIR /app
COPY package.json server.js ./
COPY src ./src
COPY public ./public

# Data lives on a volume, owned by the unprivileged "node" user.
RUN mkdir /data && chown node:node /data
USER node
VOLUME /data
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD node -e "fetch('http://127.0.0.1:3000/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]

# Example:
#   docker build -t daily-done .
#   docker run -d --name daily-done --restart unless-stopped \
#     -p 127.0.0.1:3000:3000 -v daily-done-data:/data \
#     -e APP_TZ=Asia/Kolkata -e TRUST_PROXY=true daily-done
# Put an HTTPS reverse proxy in front (see README). NODE_ENV=production makes cookies
# Secure-only, so for a quick plain-HTTP trial add: -e COOKIE_SECURE=false
