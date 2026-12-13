"""How the demo devices behave from minute to minute: response times, the short naps of power-saving devices and the steady
trickle of small events a real network produces (Wi-Fi roaming, router log lines, scan timeouts, unusual readings).

The numbers follow what a real home network with a few servers looks like over a month: wired gear answers in about a
millisecond and virtual machines in a fraction of one, Wi-Fi devices take a few milliseconds and sleeping phones sometimes
take a second; phones and tablets drop off the network several times a day for half an hour or so; a printer naps between
jobs; and the event log fills with a few dozen roaming moves and log lines a day. Used by both the month of history
(seed.py) and the five-minute simulator (live.py), so the two look the same."""

from __future__ import annotations

import random
from datetime import datetime, timedelta

from app.demo.network import BY_KEY, DEVICES, Spec, ip, mac

# ----------------------------------------------------------------------------- response times

_RTT = {"router": 0.8, "switch": 1.2, "camera": 1.5, "server": 0.9, "nas": 0.4, "vm": 0.08, "printer": 6.0, "iot": 8.0, "phone": 9.0, "tablet": 4.0, "tv": 3.0}


def rtt(spec: Spec, rng: random.Random) -> float:
    """One ping time in milliseconds, with the occasional slow answer (a sleeping phone can take a second)."""
    base = _RTT.get(spec.type, 3.0 if spec.medium == "wifi" else 0.6)
    value = base * (0.75 + 0.6 * rng.random() ** 2)          # mostly near the usual time, now and then a bit slower
    roll = rng.random()
    if spec.profile == "sleepy" and spec.medium == "wifi" and roll < 0.05:
        value += rng.uniform(150, 1100)
    elif spec.medium == "wifi" and roll < 0.02:
        value += rng.uniform(20, 120)
    elif roll < 0.01:
        value += rng.uniform(2, 8)
    return round(value, 2 if value < 10 else 1)


# ----------------------------------------------------------------------------- naps of power-saving devices

# type -> (hours between naps, low and high; nap lengths in minutes)
_NAPS = {"phone": ((2.0, 5.0), (15, 30, 30, 30, 45, 60, 120, 240)), "tablet": ((1.5, 3.5), (30, 45, 45, 60, 120, 240)),
         "printer": ((3.0, 5.0), (15, 30, 30, 45, 75))}


def away(spec: Spec, at: datetime) -> bool:
    """A phone leaves the house on weekdays during working hours."""
    return spec.type == "phone" and at.weekday() < 5 and 8.25 <= at.hour + at.minute / 60 < 17.25


def nap_spans(rng: random.Random, spec: Spec, start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    """The times a sleepy device is off the network between start and end, as (from, until) pairs."""
    (lo, hi), lengths = _NAPS.get(spec.type, _NAPS["tablet"])
    out = []
    at = start + timedelta(hours=rng.uniform(0, hi))
    while at < end:
        out.append((at, at + timedelta(minutes=rng.choice(lengths))))
        at += timedelta(hours=rng.uniform(lo, hi))
    day = start.replace(hour=0, minute=0, second=0, microsecond=0)
    while day < end:
        if spec.type == "phone" and day.weekday() < 5:
            out.append((day + timedelta(hours=8, minutes=15 + rng.randint(-20, 20)), day + timedelta(hours=17, minutes=15 + rng.randint(-30, 40))))
        day += timedelta(days=1)
    return out


def starts_nap(spec: Spec, rng: random.Random, minutes: int) -> int | None:
    """In the live simulator: the length of a nap that starts in this round of `minutes`, or None."""
    (lo, hi), lengths = _NAPS.get(spec.type, _NAPS["tablet"])
    return rng.choice(lengths) if rng.random() < minutes / ((lo + hi) / 2 * 60) else None


# ----------------------------------------------------------------------------- background events

PER_DAY = {"wifi_roamed": 30, "device_log": 25, "host_timeout": 4, "anomaly": 4}
NODES = ("n_base", "n_attic", "n_guest", "n_garage")       # the mesh nodes a Wi-Fi client roams between
ROAMERS = [s for s in DEVICES if s.medium == "wifi" and s.link == "asus" and s.type not in ("router", "iot", "camera")]
SLEEPY = [s for s in DEVICES if s.profile == "sleepy" and s.medium == "wifi"]


def _log_line(rng: random.Random) -> tuple[str, str]:
    """(device key, text) of one syslog line, as the router, the NAS or the hypervisor would send it."""
    client = rng.choice(ROAMERS)
    m = mac(client).upper()
    lines = [
        ("gw", f"[info] dnsmasq-dhcp: DHCPACK(br0) {ip(client)} {mac(client)} {client.name}"),
        ("gw", f"[info] dnsmasq-dhcp: DHCPREQUEST(br0) {ip(client)} {mac(client)}"),
        ("gw", f"[notice] roamast: eth6: disconnect weak signal strength station [{m.lower()}]"),
        ("gw", f"[notice] wlceventd: WLCEVENTD wlceventd_proc_event(530): eth6: Auth {m}, status: Successful (0)"),
        ("gw", f"[notice] wlceventd: WLCEVENTD wlceventd_proc_event(494): eth6: Deauth_ind {m}, status: 0, reason: Unspecified reason (1)"),
        ("nas", "[info] smartd: Device: /dev/ada2, SMART Usage Attribute: 194 Temperature_Celsius changed from 34 to 35"),
        ("nas", "[notice] zfsd: pool tank scrub in progress, 41% done"),
        ("pve", "[info] pvedaemon: <root@pam> successful auth for user 'monitor@pve'"),
        ("pve", "[warning] kernel: e1000e 0000:00:1f.6 eno1: NIC Link is Up 1000 Mbps Full Duplex, Flow Control: None"),
    ]
    weights = [6, 4, 3, 4, 3, 1, 1, 2, 1]
    return rng.choices(lines, weights)[0]


def background(rng: random.Random, at: datetime, minutes: int, up: dict[str, bool], ids: dict[str, int], fmt) -> list[tuple[str, int | None, str, str]]:
    """The small events of one stretch of `minutes` starting at `at`: (ts, device id, kind, detail)."""
    out: list[tuple[str, int | None, str, str]] = []
    for kind, per_day in PER_DAY.items():
        expected = per_day * minutes / 1440
        count = int(expected) + (rng.random() < expected - int(expected))
        for _ in range(count):
            when = fmt(at + timedelta(seconds=rng.randint(0, minutes * 60 - 1)))
            if kind == "wifi_roamed":
                who = [s for s in ROAMERS if up.get(s.key)]
                if not who:
                    continue
                s = rng.choice(who)
                here = BY_KEY[s.parent].name
                there = BY_KEY[rng.choice([k for k in NODES if k != s.parent])].name
                a, b = (here, there) if rng.random() < 0.5 else (there, here)
                out.append((when, ids.get(s.key), kind, f"{a} -> {b} ({s.band})"))
            elif kind == "device_log":
                key, text = _log_line(rng)
                if up.get(key, True):
                    out.append((when, ids.get(key), kind, text))
            elif kind == "host_timeout":
                who = [s for s in SLEEPY if up.get(s.key)]
                if who:
                    s = rng.choice(who)
                    out.append((when, ids.get(s.key), kind, f"{ip(s)}: nmap gave up on this host (host timeout); its ports were not refreshed"))
            elif kind == "anomaly":
                who = [s for s in DEVICES if s.medium == "wifi" and up.get(s.key)]
                if who:
                    s = rng.choice(who)
                    normal = _RTT.get(s.type, 3.0)
                    now_ms = round(normal * rng.uniform(6, 25), 1)
                    out.append((when, ids.get(s.key), kind, f"Response time of {s.name} is {now_ms:g} ms, unusual for this time of day (normally about {normal:g} ms)"))
    return out
