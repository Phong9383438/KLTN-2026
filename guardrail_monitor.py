#!/usr/bin/env python3
"""
Lightweight Edge Resource Guardrail Daemon (Scenarios 4.1 & 4.2).
Uses only Python standard library (/proc/stat, /proc/meminfo) for near-zero overhead on Raspberry Pi.

Behavior:
- Triggers GUARDRAIL when CPU > CPU_THRESHOLD (80%) OR RAM > RAM_THRESHOLD (90%)
  sustained continuously for SUSTAIN_SECONDS (30s):
    1. Stops Cowrie honeypot container (`docker stop honeypot-cowrie`)
    2. Extracts active redirected attacker IPs from OVS/iptables, drops them hard (priority=250 + iptables DROP),
       and removes all active redirect rules
    3. Sends Discord ChatOps alert
- Auto-recovers when CPU < RECOVER_CPU (50%) AND RAM < RECOVER_RAM (70%)
  sustained continuously for RECOVER_SECONDS (15s):
    1. Clears GUARDRAIL_ACTIVE state (ready for normal deception provisioning again)
    2. Sends Discord recovery notification
"""
import json
import os
import subprocess
import time
import urllib.request

CPU_THRESHOLD = float(os.getenv("CPU_THRESHOLD", "80"))
RAM_THRESHOLD = float(os.getenv("RAM_THRESHOLD", "90"))
SUSTAIN_SECONDS = int(os.getenv("SUSTAIN_SECONDS", "30"))
RECOVER_CPU = float(os.getenv("RECOVER_CPU", "50"))
RECOVER_RAM = float(os.getenv("RECOVER_RAM", "70"))
RECOVER_SECONDS = int(os.getenv("RECOVER_SECONDS", "15"))
SAMPLE_INTERVAL = int(os.getenv("SAMPLE_INTERVAL", "2"))

NODE_NAME = os.getenv("NODE_NAME", os.uname().nodename)
NODE_IP = os.getenv("NODE_IP", "")
BRIDGE = os.getenv("OVS_BRIDGE", "br-edge")
HONEYPOT_NAME = os.getenv("HONEYPOT_NAME", "honeypot-cowrie")
OVS_SCRIPT = os.getenv("OVS_SCRIPT", "/usr/local/bin/ovs_redirect.py")
DISCORD_WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL", "").strip()


def read_cpu_times():
    with open("/proc/stat", "r", encoding="utf-8") as f:
        parts = f.readline().split()[1:]
    vals = [int(x) for x in parts]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    total = sum(vals)
    return idle, total


def sample_cpu_percent(interval=1.0):
    idle1, total1 = read_cpu_times()
    time.sleep(interval)
    idle2, total2 = read_cpu_times()
    delta_total = total2 - total1
    delta_idle = idle2 - idle1
    if delta_total <= 0:
        return 0.0
    return round(100.0 * (1.0 - (delta_idle / delta_total)), 1)


def read_ram_percent():
    meminfo = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        for line in f:
            key, val = line.split(":", 1)
            meminfo[key.strip()] = int(val.strip().split()[0])
    total = meminfo.get("MemTotal", 1)
    available = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
    used = max(0, total - available)
    return round(100.0 * used / total, 1)


def get_redirected_attacker_ips():
    ips = set()
    res = subprocess.run(f"ovs-ofctl dump-flows {BRIDGE}", shell=True, capture_output=True, text=True)
    for line in res.stdout.splitlines():
        if "priority=100," in line and "nw_src=" in line:
            for token in line.split(","):
                if token.strip().startswith("nw_src="):
                    ips.add(token.strip().split("=")[1].split()[0])
    return sorted(ips)


def send_discord(title, color, fields):
    if not DISCORD_WEBHOOK_URL or "REPLACE_WITH" in DISCORD_WEBHOOK_URL:
        print(f"[DISCORD-SKIP] {title}")
        return
    payload = {
        "username": "Edge-SOAR Guardrail Daemon",
        "embeds": [{"title": title, "color": color, "fields": fields}],
    }
    req = urllib.request.Request(
        DISCORD_WEBHOOK_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "Edge-SOAR-Guardrail/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8):
            pass
    except Exception as e:
        print(f"[DISCORD-ERROR] {e}", flush=True)


def trigger_guardrail(cpu_pct, ram_pct):
    print(f"[GUARDRAIL] Overload sustained >= {SUSTAIN_SECONDS}s (CPU={cpu_pct}%, RAM={ram_pct}%)", flush=True)

    # 1. Stop Cowrie container to free CPU/RAM
    subprocess.run(f"docker stop {HONEYPOT_NAME}", shell=True, capture_output=True, text=True)

    # 2. Convert active redirected attackers to hard DROP (priority=250 + iptables DROP)
    attackers = get_redirected_attacker_ips()
    for ip in attackers:
        if os.path.exists(OVS_SCRIPT):
            subprocess.run(
                ["python3", OVS_SCRIPT, "--action", "drop", "--bridge", BRIDGE, "--attacker", ip, "--priority", "250"],
                check=False,
            )

    # 3. Remove any remaining redirect rules
    if os.path.exists(OVS_SCRIPT):
        subprocess.run(["python3", OVS_SCRIPT, "--action", "cleanup", "--bridge", BRIDGE, "--all"], check=False)

    send_discord(
        title=f"GUARDRAIL TRIGGERED on {NODE_NAME}: Sustained Overload",
        color=10038562,
        fields=[
            {"name": "Edge Node", "value": f"`{NODE_NAME}` ({NODE_IP})" if NODE_IP else f"`{NODE_NAME}`", "inline": True},
            {"name": "CPU / RAM", "value": f"CPU: **{cpu_pct}%** (>{CPU_THRESHOLD}%)\nRAM: **{ram_pct}%** (>{RAM_THRESHOLD}%)", "inline": True},
            {"name": "Dropped IPs", "value": ", ".join(attackers) if attackers else "None active", "inline": True},
            {
                "name": "Action Taken",
                "value": f"Stopped `{HONEYPOT_NAME}`, cleared redirect flows, and enforced hard DROP (priority=250 + iptables) after {SUSTAIN_SECONDS}s overload.",
                "inline": False,
            },
        ],
    )


def trigger_recovery(cpu_pct, ram_pct):
    print(f"[RECOVERY] Load normalized for {RECOVER_SECONDS}s (CPU={cpu_pct}%, RAM={ram_pct}%)", flush=True)
    send_discord(
        title=f"GUARDRAIL RECOVERED on {NODE_NAME}: Deception Ready",
        color=3066993,
        fields=[
            {"name": "Edge Node", "value": f"`{NODE_NAME}` ({NODE_IP})" if NODE_IP else f"`{NODE_NAME}`", "inline": True},
            {"name": "CPU / RAM", "value": f"CPU: **{cpu_pct}%** (<{RECOVER_CPU}%)\nRAM: **{ram_pct}%** (<{RECOVER_RAM}%)", "inline": True},
            {
                "name": "Status",
                "value": "Hardware resources returned to safe range. Edge node is ready for dynamic deception provisioning.",
                "inline": False,
            },
        ],
    )


def main():
    print(
        f"[START] Guardrail daemon on {NODE_NAME}: "
        f"CPU>{CPU_THRESHOLD}% or RAM>{RAM_THRESHOLD}% for {SUSTAIN_SECONDS}s; "
        f"recover CPU<{RECOVER_CPU}% & RAM<{RECOVER_RAM}% for {RECOVER_SECONDS}s",
        flush=True,
    )
    guardrail_active = False
    overload_since = None
    recover_since = None

    while True:
        cpu_pct = sample_cpu_percent(SAMPLE_INTERVAL)
        ram_pct = read_ram_percent()
        now = time.monotonic()

        if not guardrail_active:
            if cpu_pct > CPU_THRESHOLD or ram_pct > RAM_THRESHOLD:
                if overload_since is None:
                    overload_since = now
                    print(f"[WARN] Overload started: CPU={cpu_pct}%, RAM={ram_pct}%", flush=True)
                elif (now - overload_since) >= SUSTAIN_SECONDS:
                    trigger_guardrail(cpu_pct, ram_pct)
                    guardrail_active = True
                    overload_since = None
                    recover_since = None
            else:
                overload_since = None
        else:
            if cpu_pct < RECOVER_CPU and ram_pct < RECOVER_RAM:
                if recover_since is None:
                    recover_since = now
                elif (now - recover_since) >= RECOVER_SECONDS:
                    trigger_recovery(cpu_pct, ram_pct)
                    guardrail_active = False
                    recover_since = None
            else:
                recover_since = None


if __name__ == "__main__":
    main()
