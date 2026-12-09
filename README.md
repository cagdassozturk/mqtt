# mqtt-attack-detect — MQTT Attacks and Protocol-Aware Detection (Labtainers)

CENG519 Network Security term project. A new, reusable Labtainers laboratory that
walks a student through the full **Benign → Attack → Observe → Detect → Defend →
Verify** cycle against an insecure MQTT (IoT publish/subscribe) broker.

- **Authors:** Çağdaş Öztürk (2580884), Ali Rıza Kurt (2589117)
- **Lab directory:** [`labs/mqtt-attack-detect/`](labs/mqtt-attack-detect/)
- **Branch:** `project/2589117-mqtt-attack-detect`
- **Suggested PR title:** `[LAB] mqtt-attack-detect: MQTT attack & protocol-aware detection laboratory`
- **Upstream:** https://github.com/cengwins/Labtainers

## What’s here

```
labs/mqtt-attack-detect/
  config/        start.config, parameter.config (individualization), metadata
  dockerfiles/   7 Dockerfiles (broker, sensors, actuator, operator, attacker, ids, tap)
  broker/        insecure mosquitto config + lab/harden.sh (auth+ACL+limits)
  sensors/       sensor_sim.py        (benign telemetry + retained secret)
  actuator/      actuator.py          (door-lock/HVAC, obeys command topic)
  operator/      operator.py          (dashboard + benign bursts, scoped wildcard)
  attacker/      mqtt_attack.py       (A1 recon, A2 inject, A3 takeover, A4 flood) + solve.sh
  ids/           mqtt_ids.py          (stateful protocol-aware IDS, rules R1–R5) + analyze.py
  tap/           hidden IOT_LAN→TAP_LAN mirror
  instr_config/  goals.config, results.config  (6 auto-assessed objectives)
  docs/          student_manual.md, instructor_guide.md, technical_summary.md
```

## Install into a Labtainers fork

This repository holds the lab directory only. To build and run it:

```bash
# in your fork of cengwins/Labtainers
git checkout -b project/2589117-mqtt-attack-detect
cp -r /path/to/this/repo/labs/mqtt-attack-detect labs/
```

## Build & run

```bash
rebuild mqtt-attack-detect        # build all 7 containers from a clean environment
```

Benign traffic and the IDS start automatically. Then, as the student (see
[`docs/student_manual.md`](labs/mqtt-attack-detect/docs/student_manual.md)):

```bash
# on the attacker terminal
bash ~/solve.sh                   # reference attack chain A1–A4  (instructor guide)
# on the broker terminal
sudo bash ~/lab/harden.sh         # apply the defense
# on the attacker terminal
python3 ~/mqtt_attack.py verify   # confirm attacks now fail, telemetry still flows
# on the ids terminal
python3 ~/analyze.py              # precision / recall / F1 / detection delay
```

Assess:

```bash
stoplab mqtt-attack-detect        # student side
gradelab mqtt-attack-detect       # instructor side (6 objectives)
```

## Automated objectives

`eavesdrop_secret`, `command_injected`, `clientid_takeover`, `ids_detects_all`,
`no_false_alarms`, `hardening_effective`. See
[`docs/instructor_guide.md`](labs/mqtt-attack-detect/docs/instructor_guide.md).

## Validation status

- All student Python compiles; shell scripts pass `bash -n`.
- `goals.config` **and** `parameter.config` parse cleanly through the real
  Labtainers `GoalsParser`/`ParameterParser`.
- The detection core is tested end-to-end in pure Python: the attacker’s own
  crafted MQTT packets, fed through `mqtt_ids.py`, trigger R1–R5 while the
  operator’s scoped wildcard and authorized commands are **not** flagged.
- Not yet run: a full `rebuild` on a Docker host (no Docker in the build
  environment used here). Build the lab on a Labtainers machine before grading.

## Open-source publication

Contributed to the course Labtainers repository under its license; authors are
credited in the lab documentation and commit history. No passwords, API keys or
real captured traffic are committed.
