FROM alpine:3.20  
# Server image: services only. No attack tools, no traffic generator —  
# in the server-farm topology, clients generate traffic and the attacker  
# container generates attacks; servers only serve.  
# samba provides smbd for files.corp.lab (ROLE=files); postgresql provides  
# the db.corp.lab database (ROLE=db).  
RUN apk add --no-cache bind-tools curl ethtool iproute2 iputils nginx openssh \  
    postgresql postgresql-client python3 samba tcpdump  
COPY configs/nginx.conf /etc/nginx/nginx.conf 
# A key shared by the lab hosts, so clients can open SSH sessions to the servers.  
# It only works inside this isolated lab.  
RUN ssh-keygen -A \  
    && mkdir -p /root/.ssh /srv/files/assets \  
    && printf 'StrictHostKeyChecking no\nUserKnownHostsFile /dev/null\nLogLevel ERROR\n' > /root/.ssh/config \  
    && sed -i 's/^root:!:/root:*:/' /etc/shadow  
COPY certs/lab_key.pub /root/.ssh/authorized_keys 
RUN chmod 600 /root/.ssh/authorized_keys  
# Web content: a page, assets of mixed sizes, and downloads from 300 bytes to 20 MB.  
RUN cd /srv/files \  
    && for size in 300 800 1500 3000 6000 12000 25000 50000 100000 200000 500000 1000000 2000000 5000000 10000000 20000000; do \  
         head -c "$size" /dev/urandom > "file_$size.bin"; \  
       done \  
    && for i in 1 2 3 4 5 6 7 8 9 10 11 12; do \  
         head -c "$((i * i * 900))" /dev/urandom > "assets/asset_$i.bin"; \  
       done \  
    && python3 -c "print('<html><body>' + 'lab page ' * 2000 + '</body></html>')" > index.html  
# TLS: the lab CA signs web.crt for web.corp.lab; clients trust ca.crt.  
COPY certs/ca.crt certs/web.crt certs/web.key /etc/nginx/ssl/ 
RUN chmod 600 /etc/nginx/ssl/web.key  
COPY configs/smb.conf /etc/samba/smb.conf 
COPY entrypoints/host_start.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/host_start.sh  
ENTRYPOINT ["/usr/local/bin/host_start.sh"]  