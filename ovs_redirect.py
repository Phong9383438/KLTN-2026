#!/usr/bin/env python3
"""
Edge Node Traffic Redirection & Containment Controller (OVS br-edge + iptables).
Supports Wi-Fi (wlan0) and Tailscale (tailscale0) environments by keeping OVS OpenFlow
rules synchronized with Linux iptables NAT/Filter rules, while protecting management access.
"""
import argparse
import subprocess
import sys

IPTABLES = "/usr/sbin/iptables"
PROTECTED_IPS = {"127.0.0.1", "100.96.142.69"}  # Loopback + Controller Server (aira)


def run_cmd(cmd, check=True):
    print(f"Executing: {cmd}")
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True)


def ensure_iptables_rule(table, chain, rule_args, insert_pos="1"):
    tbl = f"-t {table} " if table else ""
    check_cmd = f"sudo {IPTABLES} {tbl}-C {chain} {rule_args}"
    res = subprocess.run(check_cmd, shell=True, capture_output=True, text=True)
    if res.returncode != 0:
        add_cmd = f"sudo {IPTABLES} {tbl}-I {chain} {insert_pos} {rule_args}"
        run_cmd(add_cmd, check=True)


def delete_iptables_rule_all(table, chain, rule_args):
    tbl = f"-t {table} " if table else ""
    del_cmd = f"sudo {IPTABLES} {tbl}-D {chain} {rule_args}"
    for _ in range(10):
        res = subprocess.run(del_cmd, shell=True, capture_output=True, text=True)
        if res.returncode != 0:
            break


def add_redirect_flow(bridge, attacker_ip, honeypot_ip, src_port, dst_port, mgmt_port=22222):
    if attacker_ip in PROTECTED_IPS:
        print(f"[SKIP] Refusing to redirect protected IP: {attacker_ip}")
        return

    # 1. Open vSwitch OpenFlow rule (SDN layer on br-edge)
    ovs_cmd = (
        f"sudo ovs-ofctl add-flow {bridge} "
        f"'priority=100,ip,nw_src={attacker_ip},tcp,tp_dst={src_port},"
        f"actions=mod_nw_dst:{honeypot_ip},mod_tp_dst:{dst_port},normal'"
    )
    run_cmd(ovs_cmd, check=True)

    # 2. Synchronized iptables DNAT for real WLAN/Tailscale packets (src_port -> honeypot_ip:dst_port)
    ensure_iptables_rule(
        "nat",
        "PREROUTING",
        f"-s {attacker_ip} -p tcp --dport {src_port} -j DNAT --to-destination {honeypot_ip}:{dst_port}",
    )
    # Also ensure forwarding to the honeypot container port is allowed
    ensure_iptables_rule(
        None,
        "DOCKER-USER",
        f"-s {attacker_ip} -d {honeypot_ip} -p tcp --dport {dst_port} -j ACCEPT",
    )
    print(
        f"[SUCCESS] Redirected {attacker_ip}:{src_port} -> {honeypot_ip}:{dst_port} "
        f"(OVS {bridge} + iptables DNAT; mgmt port {mgmt_port} unaffected)"
    )


def add_drop_flow(bridge, attacker_ip, priority=200, mgmt_port=22222):
    if attacker_ip in PROTECTED_IPS:
        print(f"[SKIP] Refusing to drop protected IP: {attacker_ip}")
        return

    # Remove any prior redirect rules for this attacker before hard-dropping
    cleanup_attacker(bridge, attacker_ip, honeypot_ip=None, src_port=None, dst_port=None, remove_drop=False)

    # 1. Open vSwitch OpenFlow drop rule on br-edge
    ovs_cmd = (
        f"sudo ovs-ofctl add-flow {bridge} "
        f"'priority={priority},ip,nw_src={attacker_ip},actions=drop'"
    )
    run_cmd(ovs_cmd, check=True)

    # 2. Synchronized iptables DROP for real WLAN/Tailscale traffic (keep mgmt port safe if needed)
    ensure_iptables_rule(None, "INPUT", f"-s {attacker_ip} -p tcp --dport {mgmt_port} -j ACCEPT")
    ensure_iptables_rule(None, "INPUT", f"-s {attacker_ip} -j DROP", insert_pos="2")
    ensure_iptables_rule(None, "DOCKER-USER", f"-s {attacker_ip} -j DROP")
    print(f"[SUCCESS] Dropped {attacker_ip} (OVS {bridge} priority={priority} + iptables INPUT/DOCKER-USER)")


def cleanup_attacker(bridge, attacker_ip, honeypot_ip="10.10.10.2", src_port="22", dst_port="2222", remove_drop=True):
    if attacker_ip:
        run_cmd(f"sudo ovs-ofctl del-flows {bridge} 'ip,nw_src={attacker_ip}'", check=False)

        # Clean matching nat PREROUTING DNAT rules for this attacker IP
        nat_list = run_cmd(f"sudo {IPTABLES} -t nat -S PREROUTING", check=False).stdout.splitlines()
        for line in nat_list:
            if f"-s {attacker_ip}/32" in line and "-j DNAT" in line:
                rule_spec = line.replace("-A PREROUTING ", "", 1)
                delete_iptables_rule_all("nat", "PREROUTING", rule_spec)

        # Clean DOCKER-USER ACCEPT/DROP rules for this attacker IP
        du_list = run_cmd(f"sudo {IPTABLES} -S DOCKER-USER", check=False).stdout.splitlines()
        for line in du_list:
            if f"-s {attacker_ip}/32" in line:
                if not remove_drop and "-j DROP" in line:
                    continue
                rule_spec = line.replace("-A DOCKER-USER ", "", 1)
                delete_iptables_rule_all(None, "DOCKER-USER", rule_spec)

        if remove_drop:
            in_list = run_cmd(f"sudo {IPTABLES} -S INPUT", check=False).stdout.splitlines()
            for line in in_list:
                if f"-s {attacker_ip}/32" in line:
                    rule_spec = line.replace("-A INPUT ", "", 1)
                    delete_iptables_rule_all(None, "INPUT", rule_spec)
        print(f"[SUCCESS] Cleaned redirect/drop rules for {attacker_ip}")


def cleanup_all_redirects(bridge):
    # Remove all priority=100 redirect flows on OVS (keep priority=0 NORMAL and drop flows intact unless requested)
    flows = run_cmd(f"sudo ovs-ofctl dump-flows {bridge}", check=False).stdout.splitlines()
    for line in flows:
        if "priority=100," in line and "nw_src=" in line:
            for token in line.split(","):
                if token.strip().startswith("nw_src="):
                    ip = token.strip().split("=")[1].split()[0]
                    run_cmd(f"sudo ovs-ofctl del-flows {bridge} 'ip,nw_src={ip}'", check=False)

    # Remove all custom PREROUTING DNAT rules targeting 10.10.10.2
    nat_list = run_cmd(f"sudo {IPTABLES} -t nat -S PREROUTING", check=False).stdout.splitlines()
    for line in nat_list:
        if "--to-destination 10.10.10." in line:
            rule_spec = line.replace("-A PREROUTING ", "", 1)
            delete_iptables_rule_all("nat", "PREROUTING", rule_spec)

    du_list = run_cmd(f"sudo {IPTABLES} -S DOCKER-USER", check=False).stdout.splitlines()
    for line in du_list:
        if "-d 10.10.10." in line and "-j ACCEPT" in line:
            rule_spec = line.replace("-A DOCKER-USER ", "", 1)
            delete_iptables_rule_all(None, "DOCKER-USER", rule_spec)
    print(f"[SUCCESS] Cleaned all active deception redirect rules on {bridge} + iptables")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="OVS + iptables Edge Deception Controller")
    parser.add_argument("--action", choices=["redirect", "drop", "cleanup"], default="redirect")
    parser.add_argument("--bridge", default="br-edge")
    parser.add_argument("--attacker", default="")
    parser.add_argument("--honeypot", default="10.10.10.2")
    parser.add_argument("--port", default="22", help="Attacker target port to intercept (default: 22)")
    parser.add_argument("--dst-port", default="2222", help="Cowrie honeypot port (default: 2222)")
    parser.add_argument("--priority", type=int, default=200, help="OpenFlow priority for drop action")
    parser.add_argument("--mgmt-port", type=int, default=22222, help="Protected SSH management port")
    parser.add_argument("--all", action="store_true", help="With --action cleanup, remove all redirect rules")

    args = parser.parse_args()
    try:
        if args.action == "redirect":
            if not args.attacker:
                parser.error("--attacker is required for --action redirect")
            add_redirect_flow(args.bridge, args.attacker, args.honeypot, args.port, args.dst_port, args.mgmt_port)
        elif args.action == "drop":
            if not args.attacker:
                parser.error("--attacker is required for --action drop")
            add_drop_flow(args.bridge, args.attacker, args.priority, args.mgmt_port)
        elif args.action == "cleanup":
            if args.all or not args.attacker:
                cleanup_all_redirects(args.bridge)
            else:
                cleanup_attacker(args.bridge, args.attacker, args.honeypot, args.port, args.dst_port, remove_drop=True)
    except subprocess.CalledProcessError as e:
        print(f"[ERROR] Command failed ({e.returncode}): {e.stderr or e}", file=sys.stderr)
        sys.exit(e.returncode)
