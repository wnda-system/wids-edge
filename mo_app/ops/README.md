# System settings for the sensor machine

Changes made outside the app on this machine, kept here so they can be
reviewed or undone. Added 2026-10-09 after repeated hard freezes.

| File | Installed as | Purpose |
|---|---|---|
| `../wifi-capture.service` | `/etc/systemd/system/wifi-capture.service` | Run the app as a service (see top of that file) |
| — | `/etc/modprobe.d/rtw88.conf` | `options rtw88_core disable_lps_deep=y` and `options rtw88_pci disable_aspm=y`: turn off WiFi power-saving modes linked to rtw88 freezes |
| `90-autoreboot-on-hang.conf` | `/etc/sysctl.d/90-autoreboot-on-hang.conf` | Panic on soft/hard lockup or a 120 s hung task, then reboot after 10 s |
| `model-c-tunnel.service` | `/etc/systemd/system/model-c-tunnel.service` | SSH tunnel sensor `127.0.0.1:8500` → br1 `127.0.0.1:8500` (Model C service), runs as `molecule`, restarts itself |
| — | `~molecule/.ssh/model_c_tunnel` + a line in br1's `~<hpc-user>/.ssh/authorized_keys` | Dedicated tunnel key, restricted on br1 to `restrict,port-forwarding,permitopen="127.0.0.1:8500",command="/bin/false"` (no shell) |
| `model_c.json.example` | `/etc/wifi-capture/model_c.json` + `/etc/wifi-capture/model_c.token` | URL and Bearer token of the Model C service on the training machine (see below) |
| `freeze-watch.sh` + `.service` | `/usr/local/sbin/freeze-watch.sh`, `/etc/systemd/system/freeze-watch.service` | At every boot, append to `/var/log/freeze-watch.log` how the previous boot ended: `clean` / `FROZE` / `PANIC` |

Install (sysctl + freeze-watch):

```bash
sudo install -m 644 ops/90-autoreboot-on-hang.conf /etc/sysctl.d/ && sudo sysctl --system >/dev/null \
  && sudo install -m 755 ops/freeze-watch.sh /usr/local/sbin/ \
  && sudo install -m 644 ops/freeze-watch.service /etc/systemd/system/ \
  && sudo systemctl daemon-reload && sudo systemctl enable freeze-watch.service
```

Read the freeze log: `cat /var/log/freeze-watch.log`

Model C client (shadow mode — `model_c_client.py`). Picked up within seconds, no restart needed:

```bash
sudo install -m 600 /dev/stdin /etc/wifi-capture/model_c.json <<< '{"enabled": true, "url": "http://127.0.0.1:8500"}'
sudo install -m 600 <token file copied from the training machine> /etc/wifi-capture/model_c.token
sudo venv/bin/python3 analysis/check_model_c_api.py <test_vectors dir>     # must end with ALL OK
```

Turn it off: set `"enabled": false` (or delete the two files).

Backend client (`backend_client.py`): sends features, alerts, heartbeats and evidence chunks to `wids-backend`. Picked up within seconds, no restart needed. Without the config file it does nothing.

```bash
# 1. On the server: create the device and copy the key it prints (shown once)
wids device create momoparadise-ch100
# 2. On the sensor
sudo install -d -m 755 /etc/wifi-capture
sudo install -m 600 /dev/stdin /etc/wifi-capture/backend.key <<< '<device key>'
# 3. If the server uses Caddy's internal CA, copy its root certificate to the sensor, e.g. from
#    /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt, and point ca_file at it.
#    TLS verification is never turned off.
sudo install -m 644 caddy-root.crt /etc/wifi-capture/caddy-root.crt
sudo install -m 600 ops/backend.json.example /etc/wifi-capture/backend.json   # then edit url / device_name
```

`hmac_key_file` is the key used to pseudonymise client MAC addresses in evidence chunks. It is created
(32 random bytes, mode 600) on first use if missing. Keep it on the sensor only. Env `WIDS_BACKEND_CONFIG` and
`WIDS_BACKEND_KEY` override the two config paths (testing).

Verify: the Backend card data is in `/api/monitor/status` under `backend` (`healthy`, `spool_pending`,
`last_error`); the device shows online in the dashboard within a minute; `ls captures/monitor/spool/` shows
what is waiting while the server is unreachable (`rejected/` holds items the server refused, 4xx).
The spool is capped at 500 MB: when full, the oldest feature segments go first, never alerts.
Without a server, try it with `python tools/sim_sensor.py --url https://... --key ... --synthetic`.
Turn it off: `"enabled": false` (or delete the files).

Undo everything:

```bash
sudo rm /etc/sysctl.d/90-autoreboot-on-hang.conf /etc/modprobe.d/rtw88.conf
sudo systemctl disable freeze-watch.service && sudo rm /etc/systemd/system/freeze-watch.service /usr/local/sbin/freeze-watch.sh
sudo reboot
```

Limits: auto-reboot only works for hangs the kernel can still detect. A
lock-up at the hardware level (e.g. a wedged PCIe link) can stop the
watchdogs too; `freeze-watch` will still record it as `FROZE` after the
next manual power cycle.
