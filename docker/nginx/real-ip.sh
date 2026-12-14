#!/bin/sh
# Runs at nginx container start (from /docker-entrypoint.d/). Writes
# /etc/nginx/conf.d/00-real-ip.conf from TRUSTED_PROXIES.
#
# Behind a reverse proxy or load balancer (how HTTPS is added), every
# request reaches nginx from the proxy's address, so the sign-in rate limits
# would give all visitors one shared budget. List the proxy's addresses in
# TRUSTED_PROXIES (comma- or space-separated IPs or CIDR ranges) and nginx
# takes the visitor's address from X-Forwarded-For instead: the rightmost
# entry that isn't itself a trusted proxy. Entries written by the visitor sit
# to the left of that one and are ignored, so they can't be forged.
#
# Empty (the default): no proxy is trusted and X-Forwarded-For is ignored.
set -eu

out=/etc/nginx/conf.d/00-real-ip.conf
proxies=$(printf '%s' "${TRUSTED_PROXIES:-}" | tr ',' ' ')

{
    echo "# Written by real-ip.sh from TRUSTED_PROXIES at container start."
    for entry in $proxies; do
        # Only IPv4/IPv6 addresses with an optional prefix length: this text
        # becomes nginx config, so nothing else may get through.
        if ! printf '%s' "$entry" | grep -Eq '^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$'; then
            echo "real-ip.sh: TRUSTED_PROXIES entry is not an IP address or CIDR range: $entry" >&2
            exit 1
        fi
        echo "set_real_ip_from $entry;"
    done
    if [ -n "$proxies" ]; then
        echo "real_ip_header X-Forwarded-For;"
        echo "real_ip_recursive on;"
    fi
} > "$out.tmp"
mv "$out.tmp" "$out"

if [ -n "$proxies" ]; then
    echo "real-ip.sh: trusting X-Forwarded-For from: $proxies"
fi
