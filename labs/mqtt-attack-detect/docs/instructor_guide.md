# MQTT Attacks and Protocol-Aware Detection — Instructor / Solution Guide

**Lab:** `mqtt-attack-detect`  **Grade container:** `ids`

## 1. Architecture

Seven containers (six visible + one hidden tap). All MQTT traffic transits the
broker on `IOT_LAN` (172.30.0.0/24), which is mirrored by the Labtainers tap onto
`TAP_LAN` (172.31.0.0/24) where the IDS passively sniffs every packet.

| Container | Addr | Role | Auto-started service |
|-----------|------|------|----------------------|
| broker | 172.30.0.10 | Mosquitto 1883, starts insecure | `mosquitto` (insecure `conf.d/lab.conf`) |
| sensors | 172.30.0.21 | 5 benign devices + retained secret | `mqtt-sensors.service` → `sensor_sim.py` |
| actuator | 172.30.0.22 | door-lock/HVAC, obeys `.../lock/cmd` | `mqtt-actuator.service` → `actuator.py` |
| operator | 172.30.0.3x | dashboard + benign generator/bursts | `mqtt-operator.service` → `operator.py` |
| attacker | 172.30.0.xx | rogue device, student workstation | none (student-driven) |
| ids | 172.31.0.3 | protocol-aware MQTT IDS | `mqtt-ids.service` → `mqtt_ids.py` |
| tap | — | hidden IOT_LAN→TAP_LAN mirror | n/a |

Benign services and the IDS start automatically after parameterization (from each
container’s `_bin/fixlocal.sh`). The student performs the attacks and the
hardening; the IDS logs alerts throughout.

## 2. Threat model

- **Protected:** smart-building MQTT bus (telemetry, a secret door code, an
  actuator command topic, an operator dashboard).
- **Attacker:** a rogue/compromised device on the IoT LAN. Has IP reachability to
  the broker and can craft arbitrary MQTT packets, but does **not** know the
  topic tree, the device ClientIds, or any credentials, and cannot sniff other
  hosts’ unicast traffic (switched LAN; L2 MitM out of scope).
- **Violated properties:** confidentiality (eavesdropping), integrity/authorization
  (command injection, retained poisoning), authentication (ClientId takeover),
  availability (flooding).
- **Defender:** passive tap + admin access to the broker. Detects and attributes
  attacks with low false positives, then hardens and verifies.

## 3. Reference solution

Benign traffic + IDS are already running at lab start. Execute, on `attacker`:

```bash
bash ~/solve.sh            # runs recon → inject → takeover → flood (A1–A4)
```

`solve.sh` performs:
- `mqtt_attack.py recon` — anonymous CONNECT; SUBSCRIBE `#` and `$SYS/#`; writes
  `recon_loot.txt` (secret line `ACCESSCODE=…`) and `lab/discovered.env`
  (SITE, actuator ClientId, command topic). **Discovery, not guessing.**
- `mqtt_attack.py inject` — PUBLISH `UNLOCK injected` to the discovered command
  topic; poisons retained `.../lock/state`.
- `mqtt_attack.py takeover` — connects with the discovered actuator ClientId
  (clean_session=False) three times, evicting the real actuator.
- `mqtt_attack.py flood <sec>` — hand-crafted CONNECT+PUBLISH flood at the
  individualized rate over raw TCP sockets.

Then harden and verify:

```bash
# on broker:
sudo bash ~/lab/harden.sh
# on attacker:
python3 ~/mqtt_attack.py verify      # writes verify_hardened.txt (HARDENING_OK)
```

`harden.sh` builds `/etc/mosquitto/passwd` from `lab/users.txt`, installs the
per-topic `acl.conf` (least privilege by role; `+` matches the per-student site),
switches the broker to `allow_anonymous false`, adds `max_connections` /
inflight / keepalive limits and `iptables` connlimit+hashlimit on 1883, and
restarts Mosquitto. The benign clients already send their credentials, so
telemetry survives; the anonymous attacker is refused.

Evaluation (on `ids`, after copying the attacker’s `attack_truth.log`):

```bash
python3 ~/analyze.py && cat ~/ids_report.txt
```

## 4. Detector design (`mqtt_ids.py`)

Stateful MQTT 3.1.1 parser over the tap. Only **behavioural** configuration
(`lab/ids.conf`): operator ClientId prefix, command-topic suffix, rate threshold
— **no hard-coded IPs**, so it survives per-student randomization.

| Rule | Fires on | Benign behaviour it spares |
|------|----------|----------------------------|
| R1 | SUBSCRIBE `#` / `$SYS/#` | operator’s scoped `site/<SITE>/+/telemetry` |
| R2 | PUBLISH to `*/cmd` from a non-`op-dashboard` ClientId | operator’s authorized commands |
| R3 | same ClientId from a 2nd IP, or reconnect churn | sensors reconnect with distinct, non-overlapping ClientIds |
| R4 | per-source MQTT rate > threshold (1 s window) | operator config bursts stay below threshold |
| R5 | reserved/malformed/oversized packets | well-formed client traffic |

## 5. Expected automated assessment

`gradelab mqtt-attack-detect` evaluates six goals (`instr_config/goals.config`):

| Goal | Passes when |
|------|-------------|
| `eavesdrop_secret` | `recon_loot.txt` contains `ACCESSCODE=` (A1) |
| `command_injected` | `actuator.log` shows `EXEC UNLOCK applied` (A2) |
| `clientid_takeover` | broker log contains `already connected` (A3) |
| `ids_detects_all` | `ids_alerts.log` has ≥1 each of R1,R2,R3,R4 |
| `no_false_alarms` | 0 alerts naming 172.30.0.21 / .22 (benign devices) |
| `hardening_effective` | `verify_hardened.txt` has `HARDENING_OK` **and** operator still received telemetry |

Sample `ids_report.txt` (one run; values vary per instance):

```
attacker IP (ground truth): 172.30.0.66
Per-attack detection and delay:
  A1_RECON     (R1): DETECTED  delay=0.05s  alerts=2
  A2_INJECT    (R2): DETECTED  delay=0.08s  alerts=1
  A3_TAKEOVER  (R3): DETECTED  delay=0.12s  alerts=1
  A4_FLOOD     (R4): DETECTED  delay=0.21s  alerts=3
  TP=4  FN=0  FP=0
  Precision = 1.000   Recall = 1.000   F1 = 1.000
```

## 6. Parameterization

`config/parameter.config`: randomized attacker/operator last octets (start.config),
HASH-derived per-student **site id**, **secret access code** and **actuator
ClientId**, and RAND flood-rate / IDS-threshold. Solutions cannot be copied and
the IDS cannot hard-code constants.

## 7. Known limitations & troubleshooting

- **TLS out of scope.** Plaintext MQTT 3.1.1 assumed (common on constrained
  devices). TLS would defeat the passive tap and is left as discussion.
- **R2 evasion:** an attacker that both avoids `$SYS`/`#` recon *and* spoofs the
  `op-dashboard` ClientId could inject a command undetected by R2 alone; discuss
  as a false-negative case (A1’s R1 normally catches the recon first).
- **Low-and-slow flooding** under the R4 threshold is intentionally detectable
  only by lowering the threshold at the cost of false positives — the core
  precision/recall trade-off (Q5/Q7).
- If the IDS logs nothing, confirm the tap is up (`ids` sees IOT_LAN traffic:
  `sudo tcpdump -ni any port 1883`) and that `mqtt-ids.service` is active.
- If benign clients cannot connect after hardening, re-check that `users.txt`
  matches the credentials embedded in the client `lab/*.conf` files.
