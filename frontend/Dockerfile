# EHS portal: static build served by nginx, with /api proxied to the EHS API.
# Runtime settings (Keycloak address, API upstream) come from environment variables,
# so one image serves every environment. See frontend/deploy/README.md.

FROM node:26-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# nginx stable branch, unprivileged image (runs as uid 101, listens on 8080).
FROM nginxinc/nginx-unprivileged:1.30-alpine
ENV EHS_API_UPSTREAM=http://api:8000 \
    EHS_OIDC_CLIENT_ID=ehs-portal \
    NGINX_ENVSUBST_FILTER=^EHS_
# Executable bit set explicitly: the entrypoint ignores .envsh files without it, and
# builds from a Windows checkout may not carry it.
COPY --chmod=0755 deploy/nginx/15-ehs-config.envsh /docker-entrypoint.d/15-ehs-config.envsh
COPY deploy/nginx/default.conf.template deploy/nginx/ehs-security-headers.inc.template /etc/nginx/templates/
COPY --from=build /src/dist /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
