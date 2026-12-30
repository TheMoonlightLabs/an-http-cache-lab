# HTTP Cache-Control Lab

An edge-deployed HTTP caching inspector and simulator built on Cloudflare Workers.

## Features
- Parses `Cache-Control` directives with scope classification (`browser`, `shared`, `both`).
- Calculates effective Browser and CDN/Shared TTLs and remaining freshness given an `Age` header.
- Lints for conflicting or hazardous combinations (`public` + `private`, `no-store` + `max-age`, `Vary: *`, `Vary: Cookie`, missing validators).
- Simulates freshness, `stale-while-revalidate`, and `stale-if-error` timelines.

## Endpoints
- `GET /` — Interactive web UI (dark/light theme, mobile responsive).
- `GET /health` — Health check (`{"ok":true}`).
- `POST /api/analyze` — JSON API accepting `{ cacheControl, age, vary, etag }`.