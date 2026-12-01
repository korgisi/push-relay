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

## Deploy with Docker

Multi-arch (`linux/amd64`, `linux/arm64`) images are built by `.github/workflows/docker-publish.yml` and published to GitHub Container Registry:

- `ghcr.io/korgisi/push-relay:latest` (stable releases tagged `v*`)
- `ghcr.io/korgisi/push-relay:edge` (latest commit on `main`)

Run the relay with your APNs credentials in `.env` (see `.env.example`):

```bash
docker run -d \
  --name korgi-push-relay \
  --restart unless-stopped \
  -p 8080:8080 \
  --env-file .env \
  ghcr.io/korgisi/push-relay:latest
```

Place a TLS reverse proxy in front of port `8080` so self-hosted servers and mobile devices connect over HTTPS.

## Related Repositories

- [`korgisi/korgi`](https://github.com/korgisi/korgi) — self-hosted Korgi server
- [`korgisi/website`](https://github.com/korgisi/website) — marketing site & universal links

## License

[MIT](LICENSE)
