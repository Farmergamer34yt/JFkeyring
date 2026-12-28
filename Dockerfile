FROM node:24-alpine
RUN apk add --no-cache openssl
WORKDIR /app
COPY server.js ./
COPY public ./public
RUN mkdir -p /data && chown node:node /data
USER node
LABEL org.opencontainers.image.title="JFkeyring"
EXPOSE 8443
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --start-interval=1s CMD ["node", "server.js", "healthcheck"]
CMD ["node", "--disable-warning=ExperimentalWarning", "server.js"]
