# reefbeat-devices-simulator

Simulate ReefBeat devices like ReefATO+, ReefDose, ReefLed, ReefRun, ReefWave,
ReefControl (Lite/Pro) and ReefPower (6/8-socket), Chihiros dosing pumps
(Bluetooth LE, see [Chihiros Dosing Pumps](#chihiros-dosing-pumps-bluetooth-le))
and Seneye monitors (cloud, see [Seneye Monitors](#seneye-monitors-cloud))

This repo has two distinct parts:

| Part             | Entrypoint            | Reads                              | Writes               | Purpose                                       |
| ---------------- | --------------------- | ---------------------------------- | -------------------- | --------------------------------------------- |
| Simulator        | `reefbeat-devices.py` | `config.json`, `devices/` fixtures | In-memory state only | Serve fixtures over HTTP like real devices    |
| Fixture exporter | `run.py`              | Real device/cloud endpoints        | `devices/` fixtures  | Capture + sanitize fixtures for the simulator |

Typical workflow:

1. Use `run.py` to export/sanitize fixtures into `devices/`.
2. Run `reefbeat-devices.py` to serve those fixtures as simulated devices.

---

## Installation

Both tools use the same Python environment and dependencies.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Optional .env file for cloud access (used by `run.py`):

```text
REEFBEAT_USERNAME=you@example.com
REEFBEAT_PASSWORD=yourpassword
```

## Simulator (Serve Fixtures)

`reefbeat-devices.py` runs the actual simulator.

It starts one HTTP server per configured device and serves responses from the
fixture tree under `devices/`.

Requests that include a JSON payload (POST/PUT) can either:

- Merge the payload into the in-memory state (using `jsonmerge`), or
- Trigger a configured `post_action` that computes a derived update.

---

### Usage

Run from the repo root so it can find `config.json` and the `devices/` tree:

```bash
./reefbeat-devices.py
```

Notes:

- If you bind to port `80` or need to add the configured IP to the host, you’ll
  typically need root privileges. The script attempts to re-run itself via
  `sudo` if startup fails.
- The IP auto-add logic is Linux-focused and assumes the interface is `eth0`
  (it uses `ip addr show/add`).

---

### Configuration (`config.json`)

The simulator reads `config.json` and expects a top-level `devices` array.
Each entry controls a single device server:

- `enabled`: Whether to start the server.
- `name`: Label used in logs.
- `base_url`: Fixture root for the device (e.g. `devices/DOSE4`).
- `ip` / `port`: Bind address.
- `access`: Per-endpoint HTTP method allow-list.
  - `no_GET`: List of paths that must not allow GET.
  - `PUT` / `POST`: Optional lists of paths that allow those methods.
- `post_actions`: Optional computed updates keyed by request path.
- `tls`: Serve over HTTPS (the cloud account). The certificate is
  `tls_cert` / `tls_key` when given, else a self-signed one made once with
  `openssl` under `config/tls/`.
- `username` / `password` (cloud account): credentials the token endpoint
  checks; left out, any credentials are accepted.
- `devices` (cloud account): names of the simulated devices the account
  lists; left out, the ReefLEDs.

`post_actions` example conceptually:

```jsonc
{
  "request": "/head/1/manual",
  "action": {
    "target": "/dashboard",
    "action": "{...python expression...}"
  }
}
```

Security note: `action` is evaluated with `eval()`. Only run configs you trust.

---

### Fixture Layout

The simulator serves one fixture file per endpoint:

```text
devices/<TYPE>/<endpoint>/data
```

For example:

```text
devices/DOSE4/device-info/data
devices/DOSE4/dashboard/data
devices/DOSE4/description.xml/data
```

`description.xml` is served as raw text; other endpoints are served as JSON.

---

### Device-Specific Write Behaviour

Some settings are written to one endpoint but reported on another, because the
real firmware exposes them twice under different names. For those, merging the
payload into the endpoint that received it is not enough: the simulator also
projects the write onto the endpoint a client polls.

| Device   | Write               | Also updates | Fields                                                                              |
| -------- | ------------------- | ------------ | ----------------------------------------------------------------------------------- |
| ReefRun  | `PUT /pump/settings` | `/dashboard` | Every field the two payloads share (`name`, `type`, `model`, `sensor_controlled`, …) |
| ReefATO+ | `PUT /configuration` | `/dashboard` | `leak.sensor_enabled` → `leak_sensor.enabled`, `buzzer.enabled` → `leak_sensor.buzzer_enabled` |

The ReefATO+ mapping is what makes the leak-sensor and buzzer enable/disable
switches usable against the simulator: they are written as `leak` and `buzzer`
on `/configuration`, but read back from `leak_sensor` on the polled
`/dashboard`. Partial payloads are supported, as on the device — a key left out
of the request keeps its previous value.

`leak_sensor.buzzer_on` is recomputed on each such write: the buzzer only
sounds while the probe is wet (`status` other than `dry`) **and** both the probe
and the buzzer are enabled, so disabling either one silences a ringing alarm.

---

### ReefATO+ Manual Fill

`POST /manual-pump` and `POST /stop` are simulated end to end, so the fill and
stop-fill buttons of a client can be exercised against the fixtures.

`is_pump_on` is the authoritative field — it goes `true` on `/manual-pump` and
`false` on `/stop`. `pump_state` and `prev_pump_state` are kept in step with it
so the three never contradict each other, and `last_pump_on_cause` becomes
`manual`.

While the pump runs, each `GET /dashboard` accounts the water dispensed since
the previous one:

| Field                                      | Behaviour                                                     |
| ------------------------------------------ | ------------------------------------------------------------- |
| `volume_left`                               | decreases, floored at 0                                       |
| `today_volume_usage` / `total_volume_usage` | increase by the same amount                                   |
| `today_fills` / `total_fills`               | increase by one when the fill ends                            |
| `last_fill_date`                            | set to the current epoch when the fill ends                   |

The volume comes from `flow_rate` on `/dashboard`, read as **milliliters per
minute** (`ATO_FLOW_RATE_PERIOD_S` in `reefbeat-devices.py` if that ever needs
revisiting). The fractional remainder is carried across polls, so a client
polling every second and one polling once dispense the same volume.

The pump stops on its own after `custom_pump_time` from `/configuration`
(30 s by default), or as soon as `volume_left` reaches 0. A fill only advances
when `/dashboard` is polled, so nothing runs away while no client is watching,
and polling faster does not dispense more water.

`days_till_empty` is deliberately left untouched: the firmware derives it from
a running average this simulator does not keep.

### ReefControl Hub (RSCONTROL Pro / Lite)

Handled in `function_extension/rs_control.py`. The probe state lives in
`/dashboard`'s `probes` list as canonical records (raw readings plus private
`_`-prefixed book-keeping); every endpoint projects what the firmware exposes.

| Area | Endpoints | Behaviour |
| ---- | --------- | --------- |
| Probes | `POST /probe/install?type=`, `POST /ble/off`, `PUT /probe/config` (array), `GET /probe/config`, `GET /probe?type&uid`, `GET /probe/info`, `POST\|DELETE /probe/disable`, `DELETE /probe`, `DELETE /setup-probes` | A new probe stays in `setup` until configured. A leak probe only takes its name in `/probe/config` (flags: 503). `GET /probe` answers in the per-type shape of a real hub. |
| Offsets | `GET\|POST\|DELETE /probe/offset?type&uid` | For the reading of temperature and ORP probes and the embedded temperature of pH, EC and ATO probes. `POST` **adds** to the current offset (captured), whole millivolts for ORP; every reading includes it. |
| Multi-point calibration | `POST /probe/calibration-enter`, `POST /probe/calibration-point-start`, `GET /probe/calibration-status`, `POST /probe/calibration-exit`, `GET /probe/calibration-log`, `POST /probe/calibration-restore`, `POST /probe/calibration-factory-reset` | pH (LOW / MID / HIGH) and EC (MID). A point is `in_progress` for `calibration_seconds` (device config, 180 s by default, as the ReefBeat app expects), with `time_left` and `stability_progress`, then `success`, or `fail_check_solution` (pH solution out of 3.5-4.5 / 6.5-7.5 / 9-10.5) / `fail_value_error` (EC out of 20-99). Exiting after a successful point dates the calibration (`last_adjustment_date`). |
| Leaks | `GET /probe?type=leak`, `GET\|PUT /leak/config`, `PUT /configuration` | `leak_status` (`dry`, `aquarium_water_leak`, `rodi_water_leak`) and the conductivity it measured. `leak_detector` is kept in step on `/configuration`, `/leak/config` and `/dashboard`. |
| Buzzer | `/dashboard.buzzer` | Sounds for a wet leak probe (detector and leak buzzer on) or a probe in danger with its buzzer on (danger buzzer on). `cause` is `leak`, `danger` or `none` (names not captured). A dismissed buzzer stays silent until the cause clears. |
| 12V ports | `PUT /ports/config` (array), `POST /port/<n>/install`, `DELETE /port/<n>`, `GET\|PUT /port/<n>/schedule`, `POST /port/<n>/toggle`, `PUT /ports/subscribe` | An uninstalled port answers 503. The state follows the schedule (`schedule` mode) or the probe rule (`sensor` mode), with hysteresis; a toggle from `off` returns to the previous automatic mode. |
| RSPower link | `POST /power/discover {"pair"}`, `POST /power/unpair`, `PUT /socket/<n>/subscribe`, `PUT /socket/<n>/unsubscribe`, `GET /subscription-info` | Pairs with the strip named in `paired_with` when it is free (no hub, no local probe), else the first free strip; both dashboards report each other. Unpairing drops the socket rules. |
| Misc | `POST /setup-finish`, `/sensor-log`, `/temperature-log` | `setup-finish` moves `/mode` and `/dashboard` to `auto`. |

Unplugged probe: `status` `disconnected` on `/dashboard`, and 503 on every
request about it (`GET /probe`, `/probe/offset`, calibration), as on a real
hub.

### ReefPower Strips (RSPOWER 6 / 8)

Handled in `function_extension/rs_power.py`, besides the fixture machinery
(toggles, schedules):

- `PUT /sockets/config` is partial, as on the strip: only the sockets sent
  change, merged by `number` into `/sockets/config` and mirrored onto
  `/dashboard` (a plain merge used to replace the whole `sockets` list);
- `DELETE /socket/<n>/config` puts the socket back to setup (`S<n+1>`) on
  both, and it stops following the local probe; the rule a paired hub keeps
  for it is removed on the hub (`PUT /socket/<n>/unsubscribe`);

- sockets in `schedule` mode follow the clock; sockets in `sensor` mode
  follow the rule the paired hub keeps for them (`/subscription-info`), else
  the rule of the local probe (`/temperature/subscriptions`), else their
  `default_state`;
- local temperature probe: `POST /sensor/install` (refused while paired
  with a hub: a strip takes one or the other), `DELETE /sensor`,
  `/temperature/config`, `/temperature/subscribe`, `/temperature`,
  `/temperature/log`, `/temperature-probe-info`, all 404 without a probe;
  `POST /probe/offset` **adds** to the offset;
- `DELETE /paired-device` unpairs both sides; `PUT /subscribe` records the
  probe type a socket follows, `PUT /unsubscribe {"sockets": [n]}` forgets
  it; `POST /setup-finish`.

Devices reach each other through `function_extension/registry.py`: all the
simulated devices run in one process.

### ReefLED Lamps (G1 / G2)

Handled in `function_extension/rs_led.py`, for the three lamps of
`config.json` (`LED_G1_160`, `LED_G2` an RSLED115, `LED_G1_90`), so a virtual
LED of the integration can group them:

- the week of programs, one per ISO weekday, written in the ReefBeat app's
  order: `POST /preset_name/<day>` `{"name"}`, the clouds, `POST /auto/<day>`,
  then `POST /auto/apply`. A program replaces the day's one as a whole:
  `{white, blue, moon}` on a G1, `{color, moon}` on a G2 (`color` points
  `{t, i1, k1, i2, k2}`), with its clouds inside on a G2 (also read back on
  `/clouds/<day>`);
- `POST /clouds/<day>` `{from, to, intensity, cloud_duration,
  no_cloud_duration}`; `DELETE /clouds/<day>` removes them (read back as
  `{}`). As the firmware, clouds must stay inside the day of light of the
  program the lamp holds, and a program must keep the clouds held inside
  its day, else `500` "Cloud period is outside the preset [rise:set]
  interval": a program with a shorter day is written after removing the
  clouds, which come back after it;
- a program name lands on the endpoints the firmware has: per day
  (`/preset_name/<day>`), in the list (`/preset_name`), or both. The write is
  accepted even when only the list exists, as the app sends it to every lamp;
- the light follows the program: in `auto` mode `/manual` and the
  dashboard's `manual` give the levels of today's program at the current
  time (yesterday's one when it runs past midnight, the week wrapping from
  Sunday to Monday), dimmed while a cloud passes (Low 75 %, Medium 55 %,
  High 35 % of the light, for `cloud_duration` minutes every
  `cloud_duration + no_cloud_duration`) and during an acclimation. A G2
  reports its intensity and colour temperature, and white/blue sensors
  derived from them. The dashboard's `current_program` shows today's name;
- `POST /manual` (white/blue/moon, or kelvin/intensity/moon on a G2, which
  computes its white and blue levels itself: written, they are ignored) and
  `POST /timer` set the levels by hand and the mode; `POST /mode`;
  `POST /identify`;
- acclimation: `POST /acclimation` `{duration, start_intensity_factor}`
  (each optional) starts it from today, as the integration and the app do
  (they send its settings only): `enabled` true, `started_on` (timestamp),
  `remaining_days` at `duration`, `current_intensity_factor` at
  `start_intensity_factor`. The light then goes back to 100 % over
  `duration` days, in equal daily steps, white/blue (or the G2 intensity)
  dimmed accordingly. Over, it turns itself off (`started_on` back to
  `"never"`); `DELETE /acclimation` stops it. Written again, it starts
  again;
- moon phase: `POST /moonphase` `{"moon_day": 1-28}` (today's day of the
  cycle, optional) turns it on, `DELETE /moonphase` turns it off. A cycle of 28 days, new moon on day 1, full
  moon on day 14: `todays_moon_day` moves on by one each day,
  `intensity` is the share of the full moon (day 2: 14 %, day 14: 100 %,
  day 28: 0 %, as real lamps report it), with `name`, `next_full_moon` and
  `next_new_moon`. While enabled, the moon channel of the programs is
  dimmed to that share (a program moon of 10 gives 1.4 on day 2); disabled,
  the program's moon is played as it is. A lamp starts on the moon day of
  its fixture. Both are mirrored on the dashboard;
- staggered sunrise of a grouped lamp: `GET /offset` `{"offset": <minutes>}`,
  `POST /offset` `{"offset"}` replaces it (`{"success": true, "message":
  "Offset saved"}`, as a real lamp answers), `DELETE /offset` sets it back
  to 0. The lamp then plays its programs that many minutes late.

The lamps follow the clock of `/sim/clock`, like the schedules of the other
devices: pin it to watch a program play at any time of day. On a lamp,
`PUT /sim/clock` `{"days": <n>}` also moves the lamps' calendar `n` days
ahead, to watch an acclimation or the moon go by (`{"days": 0}`: today).

### Cloud Account

Handled in `function_extension/rs_cloud.py`: the `CLOUD` entry of
`config.json` serves a ReefBeat account over HTTPS (port 443, self-signed
certificate), as `cloud.reef-beat.com` does. In ha-reefbeat-component,
create the local flag file that lets the account form ask for its server
(git-ignored, as for ha-aquamedic-component):

```bash
cp custom_components/redsea/simulator_enabled.example custom_components/redsea/.simulator_enabled
```

Restart Home Assistant, add a *ReefBeat Cloud API* device and give the
simulator's address (`192.168.0.251`) as the cloud server: any credentials
are accepted unless `username`/`password` are set.

| Request | Answer |
| ------- | ------ |
| `POST /oauth/token` | A bearer token (form body, password grant). |
| `GET /user`, `/aquarium` | Fixtures (`devices/CLOUD`): a sanitized user and one aquarium. |
| `GET /device` | The simulated devices, built from their `/device-info` (hwid, model, IP, firmware), all in the aquarium: the lamps by default, or the `devices` of the config. |
| `GET /reef-lights/library?include=all` | G1 programs `{id, uid, aquarium_id, aquarium_uid, name, program, clouds}`: the Red Sea ones (12K … 23K) and a user one. |
| `GET /v2/reef-lights/library` | G2 programs `{id, name, color, moon, clouds}`. |
| `POST <library>` | Adds a program (new `uid` / `id`), `201`. |
| `PUT <library>/<uid>` | Updates one: the whole program is sent, clouds left out are removed. |
| `DELETE <library>/<uid>` | Removes one. |
| `GET /reef-wave/library`, `/reef-dosing/supplement` | Fixtures. |
| `GET /firmware/api/<type>/latest` | The firmware the simulated devices of that type run: no update is offered. |
| `PUT /device/<hwid>` | Stores `name`, `grouped`, `offset`, `in_service` of a device (read back in `/device`). |
| `POST /device/manage` | `[{hwid, name, in_service, grouped, group_index}]`: every device of the aquarium at once (group and order). |
| `POST /device/<hwid>/group`, `/ungroup` | Groups / ungroups a device (the ReefWave way). |
| `PUT /aquarium/<uid>/group/<model>` | `{"properties": {"staggered", "staggered_delay"}}`: staggered sunrise of the lamps of a model, in the aquarium's `properties.groups`. |
| `POST /aquarium/<uid>/<type>/on`, `/off` | Accepted (every device of a type). |

With the lamps linked to this account, the reef card's program editor lists
the library, saves new programs and updates or deletes the user's ones,
without touching a real account. What is written stays in memory until the
simulator restarts.

### Simulator Controls

Endpoints that exist only in the simulator, to play a scenario:

| Request | Effect |
| ------- | ------ |
| `PUT /sim/probe?type=<t>&uid=<u>` | Set what a hub probe measures: `value`, `temp`, `water_level`, `leak_status`, `ppt`, `sg`; or unplug / plug it: `status` `disconnected` / `connected`. Raw values: offsets still apply. |
| `PUT /sim/buzzer` | `{"dismissed": true}`, as when the hub button is pressed. |
| `GET /sim/probes` (hub) | Raw readings of every hub probe, before offsets: what a scenario reads back and restores. |
| `GET\|PUT /sim/clock` (hub, strip or lamp) | `{"minute": 0-1439}` pins the clock the schedules follow, for every simulated device of the process; `{"minute": null}` goes back to the real time. A lamp also takes `{"days": <n>}` (its calendar moved `n` days ahead, for the acclimation and the moon) and reports it. |
| `PUT /sim/watts` (hub or strip) | `{"watts": {"<n>": W}}`: what 12V port / socket `n` (0-based) draws while powered, reported as its `consumption`; `{}` stops it. |
| `GET\|PUT /sim/temperature` (strip) | `{"value": °C}`: what the strip's local probe measures, before its offset. |

```bash
curl -X PUT "http://192.168.0.247/sim/probe?type=leak&uid=0x0032B" \
     -d '{"leak_status": "aquarium_water_leak"}'
```

An ATO rule (port or socket following an ATO probe) powers its output while the
probe reads `below`, whatever `trigger_op` the hub stored: the ReefBeat app
sends that rule without one.

### ReefControl Timelapse

`scripts/control_timelapse.py` plays a day of reef life on the simulated hub
and its strip, for a demo or a screen recording of the reef card. Unlike
`ato_timelapse.py`, which writes display values into Home Assistant, it drives
the simulator, so the whole chain runs as on real equipment: the probes move,
the hub rules switch the sockets and 12V ports, the powered outputs act back on
the water, and the probes move again. Home Assistant only sees what the
integration polls.

The water is a handful of physical quantities (`temperature`, `ph`, `orp`,
`ec`, `level`). Every probe reads one of them plus its own bias, so the
embedded temperatures of the pH, EC and ATO probes follow the temperature probe
a little apart, as real ones do. Each tick the script advances a virtual clock
(`speed` simulated minutes per second, pushed with `PUT /sim/clock` so the
schedules follow the simulated day), reads both dashboards (which makes the
simulator evaluate the rules), moves the water by its drift and by the effect
of each powered actuator, plays the events due, and writes the readings back.

```bash
cd scripts
./control_timelapse.py --scenario control_demo.yaml --show     # the plan
./control_timelapse.py --scenario control_demo.yaml --dry-run  # read only
./control_timelapse.py --scenario control_demo.yaml            # shoot
./control_timelapse.py --scenario control_demo.yaml --speed 4 --loop
```

`control_demo.yaml` is a commented example: 24 hours in about 3 minutes, with a
heater and a fan on the temperature probe, a kalk reactor on the pH probe, a
reverse-lit refugium, an ATO pump on 12V port 1 following the ATO probe, a
leak, an acknowledged alarm, an unplugged probe and a drifting sensor that the
temperature fusion flags.

| Scenario key | Meaning |
| ------------ | ------- |
| `hub`, `power` | URL or `config.json` device name; `power` defaults to the hub's `paired_with` (`--hub`, `--power`, `--no-power` override) |
| `start`, `duration`, `speed`, `tick`, `seed` | Simulated start time and length (`HH:MM`), simulated minutes per real second, real seconds per frame, noise seed |
| `ambient` | Room air: `mean`, `swing`, `peak` (a sine over the day) |
| `water` | Starting point of each quantity; anything left out is read from the probes |
| `physics.<quantity>` | `toward` (a number, `ambient`, or `{day, night, from, to}`), `rate` (share of the gap closed per hour), `noise`; `level.evaporation` (marks per hour), `ec.per_level` (mS/cm gained per mark evaporated) |
| `actuators` | `socket` (strip) or `port` (hub), numbered from 1; `watts`; `effect` per quantity, per hour while powered |
| `setup` | `sockets` / `ports` to configure first, through the app's endpoints: `mode` (`on`, `off`, `schedule` with `schedule: [{from, to}]`, `sensor` with `probe`, `sensor`, `when`, `value`, `hysteresis`, `turn`, `default`) and `name` |
| `events` | `at` (`HH:MM`, optionally with `day`, or `+HH:MM` from the start) and one or more of: `leak` (`aquarium`, `rodi`, `dry`), `unplug` / `plug`, `set` / `nudge` a quantity, `bias` a probe (`probe`, `sensor`, `delta`), `dismiss_buzzer`, `say` |

On exit the probe readings, the clock and the simulated consumption are
restored. What `setup` configured stays in the simulator: restart it to go back
to the fixtures. Lower the integration's scan interval of both devices for the
shoot, a few seconds.

### Tests

```bash
pip install pytest
python -m pytest tests
```

The tests build the devices from the fixtures without binding the
configured IPs; `tests/test_http.py` serves two of them on localhost, and
`tests/test_rs_cloud.py` the cloud account over HTTPS (it needs `openssl`).

## Chihiros Dosing Pumps (Bluetooth LE)

Third-party devices for [ha-reef-card](https://github.com/Elwinmage/ha-reef-card):
Chihiros dosing pumps are driven by the
[chihiros](https://github.com/TheMicDiet/chihiros-led-control) integration over
Bluetooth LE, not HTTP. `chihiros-devices.py` simulates them as real BLE
peripherals, so the integration discovers and drives them unchanged.

| Profile (BLE name) | Heads | Notes |
| ------------------ | ----- | ----- |
| `DYDOSE` / `DYDOSED` | 1-4 plumbed (the firmware always has 4 channels) | Legacy firmware: 50-byte info snapshot with the channel modes, captured reply layouts |
| `DYTDOS` / `DYNDOS` | 1-8 | Generic profile (the integration offers 2, 4 or 8) |

Requirements: Linux with BlueZ, `pip install bless`, and **one Bluetooth
adapter per simulated pump** (an adapter advertises one name). Run the
simulator on another adapter than the one Home Assistant listens on (a USB
dongle, or another machine near an ESPHome Bluetooth proxy): an adapter does
not see its own advertisements.

Advertising data is limited to 31 bytes: a name longer than 8 characters is
advertised alone, without the UART service (the integration finds the pumps by
their name; the service is still found once connected). `Failed to register
advertisement` otherwise means the adapter is down (`bluetoothctl power on`) or
already advertises for another program.

After the adapter was blocked (`rfkill`) or crashed, the kernel may keep its
last copy of the advertising data and never send it again: if no scanner sees
the pump, power-cycle the adapter (`sudo btmgmt -i hci0 power off && sudo
btmgmt -i hci0 power on`) before starting the simulator.

A real pump never asks for pairing, but BlueZ before 5.70 (no
`[GATT] Client = false` in `/etc/bluetooth/main.conf`) reads the central's own
GATT database once connected, and asks to pair when an attribute there needs
encryption. The simulator therefore makes the adapter pairable and registers a
Just Works agent (`Pairing agent registered` in its log): the central pairs
once and stays connected. Without that agent (run without the rights to
register it), pairing fails, the link drops and Home Assistant reconnects in a
loop with `GATT Protocol Error: Unlikely Error`. A desktop on the Home
Assistant host may show a pairing prompt once: accept it.

```bash
./chihiros-devices.py                          # every enabled pump of config/chihiros.json
./chihiros-devices.py --only DYNDOS -v         # some of them, logging every frame
./chihiros-devices.py --state-dir state/       # keep counters and calibration between runs
./chihiros-devices.py --console DYDOSE4SIM01   # no Bluetooth: type hex frames, "state", "quit"
```

`config/chihiros.json` lists the pumps: `name` (advertised, must start with
the profile), `model` (profile), `heads`, `adapter` (`hci0`...), `enabled`,
`time_speed` (1 = real time; 60 runs a day of dosing in 24 minutes).

What the pump does:

| Frames (app → pump) | Behaviour |
| ------------------- | --------- |
| `5A 04 [1]` | Legacy: info snapshot, modes `single` / `auto` / `timer` / `free` / `inactive` per channel. Generic: no answer |
| `5A 09` (clock) | Sets the pump clock (the frame has no day of month: the date of that weekday nearest to the pump's own) |
| `A5 04 [4]` / `[5]` | Lifetime / today's counters (`0x5B 0x1E` / `0x22`) |
| `A5 1B` 5 params | Manual dose. Legacy subtype `0` (calibration check) counts in the lifetime only |
| `A5 1B` 6 params | Daily settings: weekday mask (Monday = bit 6), daily volume |
| `A5 15` / `A5 17` | Schedule: single, auto (24 doses), timer (batched frames), free (windows) |
| `A5 20` | Channel active / interrupt compensation |
| `A5 16` | Calibration: test run (seconds), then measured volume → new flow |
| `A5 05` | Reset a channel's programming, or zero its lifetime counter |
| `A5 14` / `A5 1F` / `A5 3B` | Temporary run, dose delay, channel colour (logged) |

The scheduler runs the programs of the active channels on the pump clock,
whether a client is connected or not, and starts today's counters over at
midnight. Tests: `tests/test_chihiros.py` (frames from the integration's
protocol documentation and captures).

## Seneye Monitors (cloud)

Third-party devices for [ha-reef-card](https://github.com/Elwinmage/ha-reef-card):
Seneye Home, Pond and Reef monitors reach Home Assistant through the
[seneye](https://github.com/krisrice1990-alt/seneye) integration, which reads
the Seneye cloud (`https://api.seneye.com`). `seneye-devices.py` serves a
Seneye account over HTTPS with simulated tanks, so the integration runs
unchanged against it.

| Request | Answer |
| ------- | ------ |
| `GET /v2/sud?IncludeState=1` (basic auth) | The device list (what the Seneye V2 app uses, tried first) |
| `GET /v1/devices` (basic auth, or `?user=&pwd=`) | The same list (the documented API) |

Wrong credentials answer 401 when `username` / `password` are set in the
config; left out, any login is accepted. `"v2": false` makes `/v2/sud` answer
404, to watch the integration fall back to `/v1/devices`.

The same server also plays the **seneye.me website** the integration (v0.5.9
and later) reads the light spectrum from: see
[Light spectrum (seneye.me)](#light-spectrum-seneyeme).

### Pointing Home Assistant at the simulator

The integration has the addresses of the cloud built in. Two ways:

- **Patch the integration** (quickest, plain HTTP on any port): copy
  `seneye-patch-integration.py` next to Home Assistant and run it on the
  installed integration with the simulator's address. It sets `API_BASE`
  (readings) and `WEB_BASE` (spectrum), and lets that one address through the
  website client's host check. It keeps the originals (`*.sim-orig`) and
  `--revert` puts them back. Run it again after each update of the
  integration, which overwrites the patched files.

  ```bash
  ./seneye-devices.py --no-tls --ip 0.0.0.0 --port 8443        # on the simulator's machine
  docker cp seneye-patch-integration.py homeassistant:/tmp/
  docker exec homeassistant python3 /tmp/seneye-patch-integration.py \
      /config/custom_components/seneye http://192.168.0.97:8443
  docker restart homeassistant
  ```

  The simulator must answer at exactly that address: `"tls": false` (or
  `--no-tls`) for `http://`.

- **Leave it unchanged** and make Home Assistant reach the simulator under
  Seneye's names, as follows.

1. **Name**: `api.seneye.com` must resolve to the simulator's address
   (`192.168.0.252` in `config/seneye.json`) on the Home Assistant host only:
   `extra_hosts: ["api.seneye.com:192.168.0.252"]` in docker compose
   (`--add-host` with `docker run`), or a DNS rewrite for that client in
   AdGuard / Pi-hole. For the spectrum, do the same for `www.seneye.me`,
   `accounts.seneye.com` and `www.seneye.com`.
2. **Certificate**: the first run makes a small certificate authority and a
   certificate for `api.seneye.com` and the website names under `config/tls/`
   (`seneye-ca.pem`, git-ignored). A certificate made by an older version,
   without the website names, is made again with the same authority. Home Assistant verifies the cloud's certificate against the
   `certifi` bundle, so add the CA to it, inside the container:

   ```bash
   ./seneye-devices.py --print-ca > seneye-ca.pem
   docker cp seneye-ca.pem homeassistant:/tmp/
   docker exec homeassistant sh -c \
     'cat /tmp/seneye-ca.pem >> "$(python3 -c "import certifi; print(certifi.where())")"'
   docker restart homeassistant
   ```

   An image update replaces the bundle: do it again after one. Remove the
   name override when you are done, or the real account stops working.
3. Add the *Seneye* integration with the `username` / `password` of
   `config/seneye.json`: every enabled tank becomes a device.

```bash
sudo ./seneye-devices.py --add-ip               # port 443 on 192.168.0.252 (added to eth0)
sudo ./seneye-devices.py --add-ip --interface wlan0   # Pi on Wi-Fi
sudo ./seneye-devices.py --ip 0.0.0.0           # every address the machine has
./seneye-devices.py --no-tls --ip 127.0.0.1 --port 8080   # plain HTTP, for curl
./seneye-devices.py --dump                      # one device list, no server
```

### Configuration (`config/seneye.json`)

`ip` (an address of the machine: add it with `--add-ip`, or give `0.0.0.0`),
`interface` (where `--add-ip` adds it: `eth0`, `wlan0`...), `port` (443 for
the unpatched integration, any with the patch), `tls`,
`username` / `password`, `v2`, `time_speed` (1 = real time; 60 runs a day in
24 minutes, one experiment every 30 seconds), `website` (serve seneye.me,
default true), `web_session_minutes` (how long a website login lasts, default
120) and `tanks`, each with:

| Key | Meaning |
| --- | ------- |
| `id`, `description` | Device id and name in the account |
| `type` | `1` Seneye Home, `2` Pond, `3` Reef |
| `enabled`, `seed`, `time_speed` | Served or not, noise seed, per-tank speed |
| `profile` | Overrides of the water: `temp_mean`, `temp_swing`, `ph_mean`, `ph_swing`, `tan` (total ammonia, mg/L), `tan_decay` (share per hour), `salinity` (ppt), `light_on`, `light_off`, `par_max`, `kelvin_day`; of the spectrum: `rgb_dawn`, `rgb_day` (`[r, g, b]` percentages) |
| `ranges` | `{"<reading>": [low, high]}`: outside, the reading is sent with `status` 1 and an `advises` line |

### What a monitor does

A monitor records one experiment every 30 minutes of simulated time; between
two, the cloud keeps answering the last one, as the real one does (the
integration polls every few minutes for nothing new).

| Reading | Model | Behaviour |
| ------- | ----- | --------- |
| `temperature` | all | Sine over the day, warmest mid-afternoon |
| `ph` | all | Raised by the light (photosynthesis), with a lag of a few hours |
| `nh3` | all | Free share of the total ammonia at that pH and temperature (Emerson, salt raising the pKa) |
| `nh4` | Reef | The rest of the total ammonia |
| `o2` | Reef | Saturation at that temperature and salinity |
| `light` | Home, Reef | Photoperiod with one-hour ramps (%) |
| `par`, `lux`, `kelvin` | Reef | PAR follows the light, lux ≈ 35 × PAR, Kelvin `kelvin_day` lit, 0 in the dark |

Every reading carries `curr`, `avg` (last 24 h), `trend` (-1 / 0 / 1 over the
last 1 h 30), `status` (0, or 1 out of its `ranges`), `critical_in` (hours
before leaving its range at the current pace, -1 when not heading out) and
`advises`, as strings like the real API. The device `status` reports
`disconnected`, `out_of_water`, `wrong_slide`, `slide_serial`,
`slide_expires` and `last_experiment` (real epoch seconds: the integration
compares them with its own clock), plus `maintenance` (`is_active`, `ends`).

- **Disconnected**: no experiment reaches the cloud, `last_experiment` ages
  (the integration flags the readings as stale after two hours).
- **Out of water**: the flag is raised and the readings stay frozen.
- **Expired or wrong slide**: pH and NH3 stop moving; temperature and light go
  on.

### Light spectrum (seneye.me)

The official API sends no colour. The integration logs in to the seneye.me
dashboard like a browser and reads each tank's PAR, LUX and Kelvin widgets;
the simulator answers that website on the same address as the API:

| Step | Request | Answer |
| ---- | ------- | ------ |
| Login | `GET /login` | 302 to the single sign-on, then to the login form (`/accounts/...`) |
| | `POST` of the form | The `SAMLResponse` form; 403 and the form again on a wrong password |
| | `POST /login/saml/acs` | 302 to the dashboard `/<account>.<session>/` |
| Shell | `GET /<account>.<session>/` | One link per tank: `#p=<device id>`, text = its name (how the integration matches boards to tanks) |
| Board | `GET .../dashboard/board/init?p=<id>` | Widgets: PAR, LUX, Kelvin on a Reef; LUX, Kelvin on a Home or Pond |
| Widget | `GET .../dashboard/widget/rest?id=<widget>&a=load&p[period]=t` | Today's points, every 30 minutes: `{x, y, r, g, b}` (PAR, LUX), `{x, y, c}` (Kelvin) |

- `r`, `g`, `b` blend from the dawn colours to the day colours as the light
  ramps up (a blue-heavy reef light, warm white for Home and Pond), as
  percentages of the strongest channel; all 0 in the dark. `y` is the PAR, the
  lux (≈ 35 × PAR) or `kelvin_day`; `c` is that temperature's colour.
- The session rides in the account path, not in a cookie: Home Assistant's
  HTTP sessions drop cookies set by an IP address. It ends after
  `web_session_minutes`; the dashboard then redirects to the login form and
  the integration logs in again once.
- A disconnected tank sends no points: its spectrum goes unavailable.
- At night every bar is 0: pin the clock (`PUT /sim/clock {"minute": 780}`)
  to look at the card in daylight.

In the integration, the spectrum is the *Light spectrum* option (on by
default). Unpatched and not resolving the website names to the simulator, it
logs in to the real seneye.me with the simulator's account, is refused, and
asks to re-authenticate every few minutes: patch it, or turn the option off.

### Seneye simulator controls

On the same server, without authentication:

| Request | Effect |
| ------- | ------ |
| `GET /sim/tanks` | State of every tank (flags, slide days left, time of day, total ammonia, offsets) |
| `GET\|PUT /sim/tank/<id>` | `disconnected`, `out_of_water`, `wrong_slide` (booleans); `slide_days` (fit a new slide expiring in that many days, negative: expired; optional `slide_serial`); `ammonia` (add total ammonia, mg/L, consumed back over time); `temperature_offset`, `ph_offset`; `maintenance` (minutes, `null` to end it); `minute` (pin the time of day, `null` to let it run); `record: true` (an experiment now) |
| `GET\|PUT /sim/clock` | `{"minute": 0-1439 \| null}` for every tank |
| `GET\|PUT /sim/website` | Website state (logins, open sessions); `{"expire_sessions": true}` ends every login, `{"available": false}` takes the site down (503) |

```bash
curl -k -X PUT https://192.168.0.252/sim/tank/100001 \
     -d '{"ammonia": 0.8, "record": true}'
```

Tests: `tests/test_seneye.py`. With `SENEYE_INTEGRATION=<checkout of
krisrice1990-alt/seneye>`, the answers are also parsed by the integration's
own `api.py`, and a patched copy of its `web.py` logs in to the simulated
website and reads every tank's spectrum.

## Fixture Exporter (Create Fixtures)

`run.py` is a Python-based fixture exporter for the ReefBeat Devices Simulator.

It snapshots:

- Local ReefBeat device HTTP endpoints (by IP)
- Optionally ReefBeat cloud account endpoints

All outputs are written under the devices/ directory, with one folder per
device type. Each endpoint is stored as a data file.

Payloads are sanitized to remove secrets and personal data while preserving
stable relationships (aquarium ↔ device ↔ user), making the fixtures safe
to commit and suitable for automated testing.

---

### Discover Devices (Scan Mode)

Cloud-only scan (fast, no LAN probing):

```python
python run.py scan
```

LAN scan using a CIDR:

```python
python run.py scan --cidr 192.168.1.0/24
```

The output looks like this:

```bash
❯ python run.py scan --cidr 192.168.1.1/24
INFO     : LAN scanning 192.168.1.1/24...
INFO     : Enriching scan results from cloud...
```

| From      | Aquarium      | Device            | Type        | IP           | Model    | FW     |
| --------- | ------------- | ----------------- | ----------- | ------------ | -------- | ------ |
| LAN       |               | RSATO+000000000   |             | 192.168.1.92 |          |        |
| LAN+CLOUD | 80g Frag Tank | RSATO+0000000000  | reef-ato    | 192.168.1.96 | RSATO+   | 1.11.1 |
| LAN+CLOUD | 80g Frag Tank | RSDOSE4-000000000 | reef-dosing | 192.168.1.94 | RSDOSE4  | 3.0.0  |
| LAN+CLOUD | 80g Frag Tank | RSMAT-0000000000  | reef-mat    | 192.168.1.95 | RSMAT500 | 1.10.2 |
| LAN+CLOUD | Reefer 200XL  | RSATO+0000000000  | reef-ato    | 192.168.1.98 | RSATO+   | 1.11.0 |
| LAN+CLOUD | Reefer 200XL  | RSDOSE2-000000000 | reef-dosing | 192.168.1.93 | RSDOSE2  | 3.0.0  |
| LAN+CLOUD | Reefer 200XL  | RSMAT-000000000   | reef-mat    | 192.168.1.97 | RSMAT250 | 1.10.2 |

Multiple CIDRs are supported:

```python
python run.py scan --cidr 192.168.1.0/24 --cidr 192.168.1.0/24
```

Scan output is displayed as a table showing:

- Aquarium
- Device name
- Device type
- IP address
- Model
- Firmware

---

### Snapshot a Local Device

Snapshot all supported endpoints from a device by IP:

```python
python run.py --ip 192.168.1.95
```

The device type is auto-detected from `/device-info`.

To force a specific device type:

```python
python run.py --ip 192.168.1.95 --type DOSE2
```

Resulting structure:

```text
devices/
  DOSE2/
    device-info/
      data
    firmware/
      data
    description.xml/
      data
    ...
```

Each endpoint is stored in its own directory containing a `data` file.

---

### Snapshot Cloud Fixtures Only

```python
python run.py --cloud
```

Cloud fixtures are written to:

```text
devices/CLOUD/
  user/
    data
  aquarium/
    data
  device/
    data
  meta.json
```

Identifiers are sanitized, but relationships between user, aquarium,
and device are preserved. The simulated account serves its own `/device`
list (the simulated devices), not an exported one.

---

### Sanitization & ID Stability

The script maintains a local sanitize-map file to keep identifiers stable
and unique across runs.

This ensures:

- aquarium_id matches across cloud and device payloads
- aquarium_uid and user_uid remain consistent
- device hwid, mac, ip, and serials are deterministic but anonymized

The sanitize map is local-only and should be gitignored:

```text
.reefbeat_sanitize_map.json
```

The file contains no recoverable personal data and exists only to keep
fixtures internally consistent for testing.

---

### Supported Device Types

```text
ATO
DOSE2
DOSE4
MAT
LED
RUN
WAVE
POWER6         (RSPOWER6, hw_type=reef-power, 6 AC sockets)
POWER8         (RSPOWER8, hw_type=reef-power, 8 AC sockets)
CONTROLPRO     (RSCONTROLPRO, hw_type=reef-control, 4-7 probes + 2x 12V)
CONTROLLITE    (RSCONTROLLITE, hw_type=reef-control, 2 probes + 1x 12V)
```

Existing fixture trees are also used to infer endpoint lists, allowing
snapshots to remain config-driven.

---

### Summary

```text
scan        → discover devices (LAN and/or cloud)
--ip        → snapshot a local device
--cloud     → snapshot cloud endpoints only
devices/    → final simulator fixture tree
```
