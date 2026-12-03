# Runtime only. Build the plugin on Linux with make vault before testing.
ARG VAULT_RUNTIME_BASE=ubuntu:24.04
FROM ${VAULT_RUNTIME_BASE}
ARG VAULT_VERSION=2.0.4
ARG TARGETARCH
# Minimal Ubuntu images have no CA bundle to bootstrap APT over HTTPS.
# Copy only public trust roots; Ubuntu's ca-certificates package takes over below.
COPY --from=alpine:3.23 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# GitHub-hosted Docker builds may time out reaching Ubuntu mirrors on HTTP/80.
# Ubuntu 24.04 uses deb822 sources; APT supports HTTPS without curl.
RUN if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then \
        sed -i 's|http://archive.ubuntu.com/ubuntu|https://archive.ubuntu.com/ubuntu|g; s|http://security.ubuntu.com/ubuntu|https://security.ubuntu.com/ubuntu|g' /etc/apt/sources.list.d/ubuntu.sources; \
    fi && \
    apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update && \
    apt-get install -y --no-install-recommends ca-certificates curl unzip libstdc++6 && \
    cd /tmp && \
    curl -fsSLO "https://releases.hashicorp.com/vault/${VAULT_VERSION}/vault_${VAULT_VERSION}_linux_${TARGETARCH}.zip" && \
    curl -fsSLO "https://releases.hashicorp.com/vault/${VAULT_VERSION}/vault_${VAULT_VERSION}_SHA256SUMS" && \
    grep " vault_${VAULT_VERSION}_linux_${TARGETARCH}.zip$" "vault_${VAULT_VERSION}_SHA256SUMS" | sha256sum -c - && \
    unzip "vault_${VAULT_VERSION}_linux_${TARGETARCH}.zip" vault -d /usr/local/bin && \
    rm -f /tmp/vault_* && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /vault/plugins /vault/config /tmp/hcpabe-raft-test && \
    printf 'plugin_directory = "/vault/plugins"\n' > /vault/config/server.hcl
COPY tests/raft.hcl /vault/config/raft.hcl
CMD ["vault", "server", "-dev", "-config=/vault/config/server.hcl", "-dev-listen-address=0.0.0.0:8200", "-dev-root-token-id=root"]
