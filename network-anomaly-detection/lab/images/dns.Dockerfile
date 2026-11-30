FROM alpine:3.20  
RUN apk add --no-cache dnsmasq chrony iproute2  
COPY configs/dnsmasq.conf /etc/dnsmasq.conff  
COPY entrypoints/dns_start.sh /usr/local/bin/ 
RUN chmod +x /usr/local/bin/dns_start.sh  
ENTRYPOINT ["/usr/local/bin/dns_start.sh"]  