# syntax=docker/dockerfile:1.7
# tenant-provisioner (Phase 9b): the one-shot Job management-api starts to create or remove a
# customer's smtp-proxy. Holds helm, kubectl, the AWS CLI and the smtp-proxy chart; no secrets.
# Build from the repo root: docker build -f deploy/provisioner/Dockerfile .
FROM alpine:3.20

ARG TARGETARCH
ARG HELM_VERSION=v3.14.4
ARG KUBECTL_VERSION=v1.31.4

RUN apk add --no-cache bash curl jq gettext aws-cli ca-certificates \
 && curl -fsSL "https://get.helm.sh/helm-${HELM_VERSION}-linux-${TARGETARCH}.tar.gz" \
      | tar -xz -C /usr/local/bin --strip-components=1 "linux-${TARGETARCH}/helm" \
 && curl -fsSLo /usr/local/bin/kubectl \
      "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl" \
 && chmod 0755 /usr/local/bin/kubectl \
 && helm version --short && kubectl version --client=true \
 && adduser -D -u 10001 provisioner

COPY helm/smtp-proxy /opt/provisioner/chart
COPY deploy/aws-lean/values-lean.yaml /opt/provisioner/values-lean.yaml
COPY deploy/aws-lean/policy-default.yaml /opt/provisioner/policy-default.yaml
COPY deploy/provisioner/provision.sh /opt/provisioner/provision.sh
RUN chmod 0755 /opt/provisioner/provision.sh

USER 10001
# helm and kubectl keep caches under $HOME.
ENV HOME=/tmp
ENTRYPOINT ["/opt/provisioner/provision.sh"]
