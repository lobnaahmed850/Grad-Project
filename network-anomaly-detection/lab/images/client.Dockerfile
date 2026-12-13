FROM alpine:3.20  
RUN apk add --no-cache bind-tools curl ethtool iproute2 iputils openssh-client python3 tcpdump chrony samba-client postgresql-client  
RUN mkdir -p /root/.ssh \  
    && printf 'StrictHostKeyChecking no\nUserKnownHostsFile /dev/null\nLogLevel ERROR\n' > /root/.ssh/config \  
    && sed -i 's/^root:!:/root:*:/' /etc/shadow  
COPY certs/lab_key /root/.ssh/id_ed25519
COPY certs/lab_key.pub /root/.ssh/id_ed25519.pub
RUN chmod 600 /root/.ssh/id_ed25519  
COPY entrypoints/client_start.sh benign/benign_traffic.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/client_start.sh /usr/local/bin/benign_traffic.sh
ENTRYPOINT ["/usr/local/bin/client_start.sh"]  