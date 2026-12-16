FROM debian:bookworm-slim  
# Standard, published security-testing tools, used ONLY against this lab's own  
# containers on internal-only networks to generate labelled attack traffic for  
# the IDS (as CICIDS2017 was made):  
#   slowhttptest -> slow-HTTP DoS (the slowloris / GoldenEye class)  
#   nmap, nping  -> port scan, bounded SYN flood  
#   wrk, apache2-utils (ab) -> high-concurrency HTTP flood  
# Debian is used because slowhttptest is not in the Alpine mirror.  
RUN apt-get update && apt-get install -y --no-install-recommends \  
        slowhttptest nmap wrk apache2-utils curl iproute2 ethtool tcpdump ca-certificates \
        hydra medusa ncrack patator masscan hping3 siege nghttp2-client procps \  
    && rm -rf /var/lib/apt/lists/*  
# Trust the lab CA so HTTPS tools accept the intranet certificate.  
COPY certs/ca.crt /usr/local/share/ca-certificates/netguard-lab-ca.crt
RUN update-ca-certificates
# Lab-only user/password lists for ssh_patator.sh / ftp_patator.sh (nmap's ssh-brute,
# ftp-brute). One entry matches the labuser account baked into the server image; the rest
# is noise, the same shape as CICIDS2017's own Patator captures.
COPY attacks/wordlists /wordlists
COPY entrypoints/attacker_start.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/attacker_start.sh  
ENTRYPOINT ["/usr/local/bin/attacker_start.sh"]  

