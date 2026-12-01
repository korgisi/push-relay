# AGENTS.md

`korgisi/push-relay` — stateless Python 3.12 FastAPI push notification relay (managed by `uv`) deployed at `push.korgi.si` for self-hosted [Korgi](https://github.com/korgisi/korgi) servers.

## Hard invariants

- **Completely stateless**: no database, no user data storage, no persistent state on disk.
- **No sensitive logging**: never log APNs/FCM device tokens, `PUSH_RELAY_SECRET`, `RELAY_SECRET_KEY`, `APNS_PRIVATE_KEY`, or notification payload content.
- **Token binding**: `POST /register` seals `(deviceToken, environment, serverId, expiresAt)` with `RELAY_SECRET_KEY` (AES-256-GCM); `POST /push` must verify the unsealed `serverId` matches `sha256(Bearer secret)` and enforce rate limits.

## Commands

Use `uv`, never bare `python`/`pip`:

```bash
uv sync
uv run python -m src.main
PYTHONPATH=. uv run python -m unittest discover -s tests -p "test_*.py" -v
uvx --from semgrep==1.180.0 semgrep scan --config .semgrep/rules --metrics=off --error
uvx --from semgrep==1.180.0 semgrep --test --metrics=off .semgrep/rules
```

## Conventions

- Tests use stdlib `unittest` (`tests/test_*.py`), run with `PYTHONPATH=.`.
- Format/lint Python with Ruff.
- Never reference tracker ticket keys in code, comments, docstrings, test names, or config files (enforced by `.semgrep/rules/no-ticket-refs.yml`).
- Keep modules focused and under 600 lines (enforced by `.semgrep/rules/py-max-file-lines.yml`).
- Docker image (`ghcr.io/korgisi/push-relay`) is published by `.github/workflows/docker-publish.yml` on `main` (`edge`) and `v*` tags (`latest` + semver).
