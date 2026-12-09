# Outside monitor

Runs on an ops box outside Railway and outside our hotels. Every 5 minutes it checks:

- `https://cathedral.computer/` and `/console/` return 200 and are not the Railway fallback page
- `https://api.polaris.computer/health` returns 200
- a real create of the smallest sandbox, then a poll every 5 s for up to 90 s until it is running (red if it fails or vanishes, amber if still not running), then always a delete
- the Railway workspace usage limit (red when over the limit, amber when near it, if Railway exposes current usage)
- optionally (default OFF, enable with `OUTSIDE_MONITOR_HOTEL_DISK_ENABLED=1`), shared-hotel `room_data_used_pct` via `GET /v1/broker/hotels` (amber at `>= 70%`, red at `>= 80%`, clears 5 points under the warn line; skips reserved, lent/Const, dedicated, pin-only, and miner hotels)

It posts to Telegram only when a check changes state, and once an hour while anything stays red.
Alerts never contain dollar amounts or secrets.

## Install (operator: Fred)

Fred places every secret file himself. Nothing secret is in this repo.

1. Copy the files:
   ```
   sudo install -d -m 0755 /opt/outside-monitor
   sudo install -m 0755 monitor.py /opt/outside-monitor/monitor.py
   sudo install -m 0644 outside-monitor.service outside-monitor.timer /etc/systemd/system/
   sudo install -d -m 0700 /etc/outside-monitor /etc/outside-monitor/secrets
   sudo install -m 0600 outside-monitor.env.example /etc/outside-monitor/outside-monitor.env
   ```
2. Create the secret files as root, mode 0600, one value per file (type them in an editor, not on a command line):
   - `/etc/outside-monitor/secrets/probe-key`: the sandbox API probe key. Either the bare key, or a full header line such as `Name: value`.
   - `/etc/outside-monitor/secrets/railway-token`: a Railway token that can read the workspace.
   - `/etc/outside-monitor/secrets/telegram-bot-token`: the alert bot token.
   ```
   sudo chown root:root /etc/outside-monitor/secrets/*
   sudo chmod 600 /etc/outside-monitor/secrets/*
   ```
3. Edit `/etc/outside-monitor/outside-monitor.env`: set `OUTSIDE_MONITOR_RAILWAY_WORKSPACE_ID` and `OUTSIDE_MONITOR_TELEGRAM_CHAT_ID`.
4. Start it:
   ```
   sudo systemctl daemon-reload
   sudo systemctl enable --now outside-monitor.timer
   sudo systemctl start outside-monitor.service   # one run now
   journalctl -u outside-monitor.service -n 20
   ```
   The journal shows one line per check (`name state`) and nothing else.

## Behaviour

- State lives in `/var/lib/outside-monitor/state.json`. If Telegram cannot be reached, the state is not saved, so the change is retried next run.
- A refused probe key or Railway token shows as amber ("not being checked"), not red, because it is a fault of the monitor, not of production.
- Railway usage: the limit state (`isOverLimit`) is always checked. Near-limit amber needs a current usage field from Railway; if the schema does not have it, only the limit state is reported.

## Tests

```
python3 -m pytest ops/outside-monitor/test_monitor.py
```
