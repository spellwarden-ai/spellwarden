# Trust the certificate authority of the outbound intercept, then wait for the probe's commands.
for _ in $(seq 1 50); do [ -s /etc/cloudflare/certs/cloudflare-containers-ca.crt ] && break; sleep 0.2; done
cp /etc/cloudflare/certs/cloudflare-containers-ca.crt /usr/local/share/ca-certificates/cloudflare-containers-ca.crt && update-ca-certificates >/dev/null 2>&1
touch /tmp/ready
exec sleep 3600
