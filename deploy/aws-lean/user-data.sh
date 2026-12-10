#!/usr/bin/env bash
# EC2 first-boot bootstrap for the lean deployment (Amazon Linux 2023).
# Installs k3s, helm and automatic security updates. The application stack is
# applied later by `lean-up.sh deploy` (host/deploy.sh) over SSM.
#
# Output: /var/log/cloud-init-output.log   Marker: /var/lib/smtp-proxy-lean/bootstrapped
set -euo pipefail

K3S_CHANNEL="stable"
K3S_VERSION=""          # pin e.g. "v1.33.5+k3s1"; empty = latest on K3S_CHANNEL
HELM_VERSION="v3.16.3"

ARCH="$(uname -m)"
case "$ARCH" in
  aarch64) HELM_ARCH=arm64 ;;
  x86_64)  HELM_ARCH=amd64 ;;
  *) echo "unsupported arch $ARCH" >&2; exit 1 ;;
esac

# --- OS packages + automatic security updates -------------------------------
dnf -y install gettext jq tar dnf-automatic
sed -i -e 's/^upgrade_type *=.*/upgrade_type = security/' \
       -e 's/^apply_updates *=.*/apply_updates = yes/' /etc/dnf/automatic.conf
systemctl enable --now dnf-automatic.timer

# --- k3s ---------------------------------------------------------------------
# traefik stays enabled: it answers Let's Encrypt HTTP-01 challenges on :80.
# ServiceLB (klipper) binds the smtp-proxy LoadBalancer Service to host :25/:587.
# The kube-router NetworkPolicy controller enforces the chart's NetworkPolicy.
mkdir -p /etc/rancher/k3s
cat >/etc/rancher/k3s/config.yaml <<'EOF'
write-kubeconfig-mode: "0600"
secrets-encryption: true
kubelet-arg:
  - "system-reserved=cpu=100m,memory=384Mi"
  - "kube-reserved=cpu=100m,memory=256Mi"
  - "eviction-hard=memory.available<200Mi"
EOF
export INSTALL_K3S_CHANNEL="$K3S_CHANNEL"
if [[ -n "$K3S_VERSION" ]]; then export INSTALL_K3S_VERSION="$K3S_VERSION"; fi
curl -sfL https://get.k3s.io | sh -s - server

export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
until grep -q ' Ready' <<<"$(k3s kubectl get nodes 2>/dev/null)"; do sleep 5; done

# --- helm --------------------------------------------------------------------
curl -fsSL "https://get.helm.sh/helm-${HELM_VERSION}-linux-${HELM_ARCH}.tar.gz" -o /tmp/helm.tgz
tar -C /tmp -xzf /tmp/helm.tgz "linux-${HELM_ARCH}/helm"
install -m 0755 "/tmp/linux-${HELM_ARCH}/helm" /usr/local/bin/helm
rm -rf /tmp/helm.tgz "/tmp/linux-${HELM_ARCH}"

# Convenience for SSM shell sessions (root only — kubeconfig is 0600).
cat >/etc/profile.d/k3s.sh <<'EOF'
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
alias kubectl='k3s kubectl'
EOF

mkdir -p /var/lib/smtp-proxy-lean
date -u +%FT%TZ >/var/lib/smtp-proxy-lean/bootstrapped
echo "smtp-proxy-lean bootstrap complete"
