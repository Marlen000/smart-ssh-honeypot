FROM alpine:3.20
RUN apk add --no-cache iptables ip6tables
COPY infra/egress_guard.sh /egress_guard.sh
RUN chmod +x /egress_guard.sh
ENTRYPOINT ["/egress_guard.sh"]
