# syntax=docker/dockerfile:1
# Build context: the repository root (see docker-compose.yml).
FROM node:22-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
COPY sdk/package.json sdk/
COPY dashboard/package.json dashboard/
RUN npm ci
COPY sdk sdk
COPY dashboard dashboard
RUN npm run build -w sdk && npm run build -w dashboard

# nginx running as an unprivileged user, listening on 8080
FROM nginxinc/nginx-unprivileged:1.27-alpine
COPY dashboard/nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /src/dashboard/dist /usr/share/nginx/html
ENV PHANTOM_ENGINE_URL=http://engine:8000 \
    PHANTOM_API_KEY=""
EXPOSE 8080
