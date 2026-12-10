# Integration tests (real Bitwarden CLI + Vaultwarden)

These run the real `bw` CLI against a throwaway [Vaultwarden](https://github.com/dani-garcia/vaultwarden) server. They are skipped unless `BWMCP_IT_SERVER` is set. CI runs them in the `integration` job.

The current CLI refuses plain-HTTP servers, so Vaultwarden needs TLS:

```bash
mkdir -p /tmp/vwtls && cd /tmp/vwtls
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
chmod 644 key.pem
docker run -d --name vw -p 8089:8089 -v /tmp/vwtls:/tls:ro -e ROCKET_PORT=8089 \
  -e 'ROCKET_TLS={certs="/tls/cert.pem",key="/tls/key.pem"}' \
  -e SIGNUPS_ALLOWED=true -e I_REALLY_WANT_VOLATILE_STORAGE=true vaultwarden/server:1.37.5

npm i -g @bitwarden/cli
BWMCP_IT_SERVER=https://127.0.0.1:8089 NODE_EXTRA_CA_CERTS=/tmp/vwtls/cert.pem npm run test:integration
```

Each run registers a fresh account, logs the CLI in to a temporary data directory, and never touches your real `bw` setup.
