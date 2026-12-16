FROM debian:bookworm-slim
# Benign client on the same OS as the attackers, so the TCP stack (window sizes, options)
# can't tell attack traffic from benign traffic. Same tools and script as client.Dockerfile.
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates dnsutils ethtool iproute2 iputils-ping openssh-client \
        smbclient postgresql-client chrony procps \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /root/.ssh /etc/chrony \
    && printf 'StrictHostKeyChecking no\nUserKnownHostsFile /dev/null\nLogLevel ERROR\n' > /root/.ssh/config
COPY certs/lab_key /root/.ssh/id_ed25519
COPY certs/lab_key.pub /root/.ssh/id_ed25519.pub
RUN chmod 600 /root/.ssh/id_ed25519
COPY entrypoints/client_start.sh benign/benign_traffic.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/client_start.sh /usr/local/bin/benign_traffic.sh
ENTRYPOINT ["/usr/local/bin/client_start.sh"]
