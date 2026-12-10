# AL Security portal: the prebuilt dist/ served by unprivileged nginx (UID 101, port 8080).
# CI builds dist/ once (npm ci && npm run build) and uses the same files here and on S3, so
# this image has no build stage. Locally: (cd portal && npm ci && npm run build) first.
#   docker build -f portal/Dockerfile -t portal:local .
FROM nginxinc/nginx-unprivileged:1.27-alpine

# Rendered by the image's entrypoint with envsubst at start (see deploy/*.template).
ENV CSP_CONNECT_SRC="" \
    HSTS_HEADER="max-age=31536000; includeSubDomains"
COPY portal/deploy/nginx.conf.template /etc/nginx/templates/default.conf.template
COPY portal/deploy/security-headers.inc.template /etc/nginx/templates/security-headers.inc.template
COPY portal/dist/ /usr/share/nginx/html/
# config.json comes from a ConfigMap in Kubernetes; the built-in one says sign-in isn't set up.

USER 101
EXPOSE 8080
