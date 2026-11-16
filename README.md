# system-api

A small Rust HTTP API for inspecting host system metrics. Built with Axum and sysinfo; SQLite stores request logs, banned IPs, and periodic metric snapshots.

## Run locally

Requires a Rust toolchain with Cargo. From the repository root:

```sh
API_KEY=your-secret-key cargo run
```

The server listens on `0.0.0.0:3000` and creates or opens `system_api.db` in the current working directory. Set a strong `API_KEY` before starting it. For example:

```sh
curl http://localhost:3000/health
curl -H 'x-api-key: your-secret-key' http://localhost:3000/summary
```

`/health` is public; all other routes require the `x-api-key` header. The server logs requests to SQLite and rejects requests from banned IPs.

## Routes

| Method | Path | Description |
| --- | --- | --- |
| GET | `/health` | Health check |
| GET | `/summary` | System, memory, CPU, load, uptime, disk, and network overview |
| GET | `/system`, `/memory`, `/cpu`, `/load`, `/uptime` | Individual host metrics |
| GET | `/disks`, `/network`, `/processes`, `/temperatures`, `/users` | Host resources and users (`/processes` returns up to 50 processes) |
| GET | `/history?metric=cpu&range=1h` | Stored metric snapshots (up to 500) |
| GET | `/logs` | Latest 100 request logs |
| POST | `/ban`, `/unban` | Ban or unban an IP address |

`/history` accepts `cpu`, `memory`, `swap`, `load_one`, `load_five`, or `load_fifteen` as its required `metric` parameter. The optional `range` uses `s`, `m`, `h`, or `d` (default: `1h`). Snapshots are recorded every 30 seconds.

To ban an IP:

```sh
curl -X POST http://localhost:3000/ban \
  -H 'x-api-key: your-secret-key' \
  -H 'Content-Type: application/json' \
  -d '{"ip_address":"192.0.2.1"}'
```

Use the same JSON body with `/unban` to remove the ban. Bind to a trusted network or put the service behind a secure reverse proxy before exposing host details publicly.
