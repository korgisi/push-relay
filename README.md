# Korgi Push Relay

Stateless APNs push relay for self-hosted [Korgi](https://github.com/korgisi/korgi) servers (`push.korgi.si`).

A self-hosted server cannot hold the App Store app's APNs `.p8` signing key. This service holds that key and forwards push notifications to Apple without storing user data, without a database, and without logging device tokens, server secrets, or payload content.

## Protocol

### 1. Device registration (`POST /register`)

Called by the iOS app once it has read `push.relayUrl` and `push.serverId` (`sha256(PUSH_RELAY_SECRET)`) from `GET /api/v1/server` on the user's self-hosted Korgi server.

Request:

```json
{
  "deviceToken": "<hex APNs token>",
  "environment": "production",
  "serverId": "<64-char hex sha256 of server secret>"
}
```

Response (`200`):

```json
{
  "relayToken": "krg_pt1_...",
  "expiresAt": "2027-11-26T12:00:00Z"
}
```

`relayToken` is an AES-256-GCM sealed blob binding `(deviceToken, environment, serverId, expiresAt)` with the relay's `RELAY_SECRET_KEY`. The app then saves `relayToken` on its self-hosted server via `POST /api/v1/devices`.

### 2. Sending a push (`POST /push`)

Called by a self-hosted server with `Authorization: Bearer <PUSH_RELAY_SECRET>`.

Request:

```json
{
  "token": "krg_pt1_...",
  "payload": {
    "kind": "reply_ready",
    "chatId": "c1",
    "runId": "r1",
    "encrypted": "<optional AES-256-GCM ciphertext>",
    "aps": {
      "alert": { "title": "Your reply is ready" },
      "sound": "default",
      "mutable-content": 1,
      "thread-id": "c1"
    }
  },
  "collapseId": "r1"
}
```

Response (`200`):

```json
{
  "ok": true,
  "dead": false,
  "status": 200,
  "reason": null
}
```

When `dead` is `true` (APNs `410 Unregistered`, `400 BadDeviceToken`, `400 DeviceTokenNotForTopic`, or an expired relay token), the server deletes its stored token row.

### 3. Health (`GET /healthz`)

Returns `200 {"status": "ok"}`.

## Run locally

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
cp .env.example .env
uv sync
uv run python -m src.main
```

Run tests:

```bash
PYTHONPATH=. uv run python -m unittest discover -s tests -p "test_*.py" -v
```

## Deployment (Fly.io)

`push.korgi.si` is hosted by Korgi on [Fly.io](https://fly.io) using [`fly.toml`](fly.toml) and the repository's `Dockerfile`. Merging to `main` triggers `.github/workflows/deploy.yml`, which runs the test suite and rolls out via `flyctl deploy --remote-only --strategy canary` (verifying `/healthz` before shifting traffic).

### Initial Fly.io setup

```bash
# 1. Create the Fly app (matches `app` in fly.toml)
flyctl apps create korgi-push-relay

# 2. Set required secrets (never commit these).
#    First-time provisioning only: generate a fresh RELAY_SECRET_KEY below.
#    When migrating an already-serving endpoint, reuse the existing host's
#    RELAY_SECRET_KEY and also set BLOCKED_SERVER_IDS="<comma-separated-ids>"
#    if the previous host had active blocks, so stored relay tokens and
#    server blocks remain enforced across cutover/rollback.
flyctl secrets set \
  RELAY_SECRET_KEY="$(openssl rand -hex 32)" \
  APNS_KEY_ID="YOUR_APNS_KEY_ID" \
  APNS_TEAM_ID="YOUR_APPLE_TEAM_ID" \
  APNS_PRIVATE_KEY="$(awk 'NF {sub(/\r/, ""); printf "%s\\n",$0;}' /path/outside/repo/AuthKey_YOUR_KEY_ID.p8)"

# 3. Deploy and attach custom domain TLS certificate
flyctl deploy --remote-only --strategy canary
flyctl certs create push.korgi.si
```

Before pointing DNS for `push.korgi.si` to the A/AAAA records shown by `flyctl ips list` (and after any APNs credential change):

- **Verify push delivery end-to-end**: `/healthz` checks HTTP process liveness only and cannot confirm Apple accepts `APNS_KEY_ID` / `APNS_TEAM_ID`. Send a representative production push (`POST /register` + `POST /push` returning `ok: true`) against `https://korgi-push-relay.fly.dev` before routing live traffic.
- **If migrating an existing endpoint**: verify on `https://korgi-push-relay.fly.dev` that a pre-cutover `relayToken` is accepted and any `BLOCKED_SERVER_IDS` entry is rejected (`403`) before exposing the app to registration or push traffic.
- **Configure CD credentials**: create a protected `production` environment in GitHub Actions (restricted to `main`) and add a scoped Fly deploy token (`flyctl tokens create deploy -x 999999h`) as the `FLY_API_TOKEN` **environment secret** in `production` (do not create a repository-scoped secret).

### Running the container manually

If you want to run the relay yourself for a custom fork of the iOS app, build the image locally from `Dockerfile`:

```bash
docker build -t korgi-push-relay .
docker run -d \
  --name korgi-push-relay \
  --restart unless-stopped \
  -p 8080:8080 \
  --env-file .env \
  korgi-push-relay
```

Place a TLS reverse proxy in front of port `8080` so self-hosted servers and mobile devices connect over HTTPS.

## Related Repositories

- [`korgisi/korgi`](https://github.com/korgisi/korgi) — self-hosted Korgi server
- [`korgisi/website`](https://github.com/korgisi/website) — marketing site & universal links

## License

[MIT](LICENSE)
