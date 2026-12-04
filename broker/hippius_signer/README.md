# hippius-signer (AB#1145)

Signs btauth/1 headers for the broker's Hippius management calls, so the broker (`thinbroker`, `NoNewPrivileges`) never holds the `gamma_pay` hotkey. Spec: `docs/VM_HIPPIUS_STORAGE_SPEC.md` 3.1 and 3.2.

**The key is not placed by this PR.** It goes on a broker host only after storage step 2 ships and Toby gives the go. Fred can still say "no key"; then the signer is not installed and disk-short VMs stay sold out, as today.

## What it does

- Socket `/run/hippius-signer/sign.sock` (root:thinbroker 0660). One JSON line in, one JSON line out, per connection.
- Signs only the six object store routes the broker calls (`PAID_ROUTES`: sub-token create, list and revoke, bucket create, master token mint and revoke; GET and POST only; paid, $0.001 each) and `GET /api/billing/gamma/balance?hotkey=<own ss58>` (free). The receiver is pinned in code.
- A paid answer carries `cap_state` (`ok`, `warn` from 80%, `reached`), `paid_calls_today` and `cap`; the broker logs the OPS-ALERT in its own log. The signer also logs one on every refusal at or over the cap, at most once an hour.
- `LimitCORE=0`: no core dump can carry the key.
- Daily cap on paid signatures: `HIPPIUS_SIGNER_MAX_PAID_CALLS_PER_DAY` (default 500, UTC day), counted durably in `/var/lib/hippius-signer/paid-calls.json` before each signature. `[OPS-ALERT]` lines in the journal at 80% and at the cap, and when the counter is unusable (paid calls then refused).

## Install (Ubuntu 24.04 with Python 3.12, or 26.04 with 3.14; as root)

```sh
install -d -m 0755 /opt/hippius-signer
python3 -m venv /opt/hippius-signer/venv
/opt/hippius-signer/venv/bin/pip install --only-binary=:all: --require-hashes -r broker/hippius_signer/requirements.txt
install -m 0644 broker/hippius_signer/hippius_signer.py /opt/hippius-signer/hippius_signer.py
install -m 0644 broker/hippius_signer/hippius-signer.socket broker/hippius_signer/hippius-signer.service /etc/systemd/system/
install -d -m 0700 -o root -g root /etc/hippius-signer
printf 'HIPPIUS_SIGNER_HOTKEY_SS58=<public ss58 of the gamma_pay hotkey>\n' > /etc/hippius-signer/signer.env
chmod 0644 /etc/hippius-signer/signer.env
systemctl daemon-reload
```

Key placement, only after the go above:

```sh
install -m 0600 -o root -g root /dev/null /etc/hippius-signer/hotkey
# write the hotkey file JSON (secretSeed or secretPhrase), a mnemonic, or a 0x seed into it
systemctl enable --now hippius-signer.socket
```

Check: `systemctl start hippius-signer.service` exits non-zero with a plain message if the credential is missing, empty, unparseable or derives another ss58. A status request over the socket answers `{"ok":true,"hotkey":...,"cap":...}`.

## Remove

`systemctl disable --now hippius-signer.socket hippius-signer.service`, then delete `/etc/hippius-signer/hotkey`. The broker's storage gate closes; live VM keys lapse within 7 days (spec 9).

## Tests

`python3 -m pytest -q tests/test_hippius_signer.py` (CI collects only `tests/`). The real sr25519 test runs only where `bittensor_wallet` is installed.
