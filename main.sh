#!/usr/bin/env python3
import subprocess
import json
import platform
import os
from datetime import datetime

# --------------------------------------------------
# Helpers
# --------------------------------------------------

def run_cmd(cmd):
    try:
        return subprocess.check_output(
            cmd, shell=True, stderr=subprocess.DEVNULL
        ).decode().strip()
    except:
        return None


def read_file(path):
    try:
        with open(path, "r") as f:
            return f.read().strip()
    except:
        return None


# --------------------------------------------------
# CPU
# --------------------------------------------------

def get_cpu_model():
    raw = run_cmd("awk -F ':' '/model name/ {print $2; exit}' /proc/cpuinfo")
    if raw:
        return raw.strip()
    return None


# --------------------------------------------------
# RAM
# --------------------------------------------------

def get_ram():
    raw = run_cmd("free -m")
    if not raw:
        return None

    for line in raw.splitlines():
        parts = line.split()
        if parts[0].lower().startswith(("mem", "speicher", "arbeitsspeicher")):
            return {
                "total_mb": int(parts[1]),
                "used_mb": int(parts[2]),
                "free_mb": int(parts[3]),
                "shared_mb": int(parts[4]),
                "buffers_cache_mb": int(parts[5]),
                "available_mb": int(parts[6]),
            }
    return None


# --------------------------------------------------
# NodeJS
# --------------------------------------------------

def get_node_version():
    v = run_cmd("node -v")
    if v:
        return v
    return run_cmd("nodejs -v") or None


# --------------------------------------------------
# Docker Containers
# --------------------------------------------------

def get_docker_containers():
    raw = run_cmd("docker ps --format '{{.Names}}|||{{.Image}}|||{{.Ports}}'")
    if not raw:
        return []

    containers = []
    for line in raw.splitlines():
        name, image, ports = line.split("|||", 2)
        containers.append({
            "name": name,
            "image": image,
            "ports": ports if ports else None
        })
    return containers


# --------------------------------------------------
# Docker Ports
# --------------------------------------------------

def get_docker_ports():
    raw = run_cmd("docker ps --format '{{.Ports}}'")
    if not raw:
        return []

    ports = set()

    for line in raw.splitlines():
        if not line:
            continue

        entries = line.split(",")
        for e in entries:
            e = e.strip()

            # host:port -> container
            if "->" in e and ":" in e:
                host = e.split("->")[0]
                port = host.rsplit(":", 1)[-1]
                try:
                    ports.add(int(port))
                except:
                    pass

            # container-only port (80/tcp)
            elif "/" in e and ":" not in e:
                port = e.split("/")[0]
                try:
                    ports.add(int(port))
                except:
                    pass

    return sorted(list(ports))


# --------------------------------------------------
# NGINX (Version C)
# --------------------------------------------------

def get_nginx_version():
    raw = run_cmd("sudo nginx -v 2>&1")
    if raw and "nginx version" in raw:
        return raw.replace("nginx version: ", "").strip()
    return None


def get_nginx_modules():
    raw = run_cmd("sudo nginx -V 2>&1 | grep -- \"-module\"")
    if not raw:
        return []
    mods = []
    for part in raw.split("--"):
        if "module" in part:
            mods.append(part.strip().replace("with-", ""))
    return list(set(mods))


def get_nginx_enabled_sites():
    raw = run_cmd("ls /etc/nginx/sites-enabled")
    if not raw:
        return []
    return raw.splitlines()


def get_nginx_ports():
    raw = run_cmd("sudo nginx -T 2>/dev/null | grep -i 'listen'")
    if not raw:
        return []

    ports = set()

    for line in raw.splitlines():
        line = line.strip().replace(";", "")

        if "listen" not in line:
            continue

        part = line.split("listen", 1)[1].strip().split()[0]

        part = (
            part.replace("[::]:", "")
            .replace("0.0.0.0:", "")
            .replace("localhost:", "")
        )

        try:
            ports.add(int(part))
        except:
            continue

    return sorted(list(ports))


def sanitize_upstream(target):
    if not target:
        return None

    t = target.strip().replace(";", "")
    t = t.replace("http://", "").replace("https://", "")

    if "@" in t:
        t = t.split("@")[-1]

    t = t.split("/")[0]

    # private IPs mask
    private = ["127.", "10.", "172.", "192.168."]
    if any(t.startswith(p) for p in private):
        return "internal-service"

    # external addresses mask
    forbidden = ["tplinkdns.com", "local", "lan"]
    if any(x in t for x in forbidden):
        return "internal-service"

    return t if t else None


def get_nginx_upstreams():
    raw = run_cmd(
        "grep -R 'proxy_pass' /etc/nginx/sites-enabled | sed 's/.*proxy_pass //; s/;.*//'"
    )
    if not raw:
        return []

    upstreams = []
    for line in raw.splitlines():
        clean = sanitize_upstream(line)
        if clean and clean not in upstreams:
            upstreams.append(clean)

    return upstreams


# --------------------------------------------------
# ALL Ports Combined
# --------------------------------------------------

def get_all_listen_ports():
    raw = run_cmd("ss -tuln")
    if not raw:
        return []

    ports = set()

    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue

        local = parts[4]
        if ":" in local:
            port = local.rsplit(":", 1)[-1]
            try:
                ports.add(int(port))
            except:
                continue

    return sorted(list(ports))


def get_all_ports_combined():
    ports = set()

    for p in get_all_listen_ports():
        ports.add(p)
    for p in get_nginx_ports():
        ports.add(p)
    for p in get_docker_ports():
        ports.add(p)

    return sorted(list(ports))


# --------------------------------------------------
# Firewall (AI)
# --------------------------------------------------

def get_firewall_rules_ai():
    nft_tables = run_cmd("nft list tables")
    if nft_tables:
        chains_raw = run_cmd("nft list ruleset | grep 'chain '")

        chains = []
        if chains_raw:
            for line in chains_raw.splitlines():
                clean = (
                    line.replace("chain", "")
                    .replace("{", "")
                    .replace("\t", "")
                    .strip()
                )
                name = clean.split()[0]
                if name not in chains:
                    chains.append(name)

        return {
            "type": "nftables",
            "tables": nft_tables.splitlines(),
            "chains": [{"name": c} for c in chains[:20]],
        }

    ufw = run_cmd("ufw status")
    if ufw:
        return {"type": "ufw", "summary": ufw.splitlines()}

    ipt = run_cmd("iptables -L -n")
    if ipt:
        return {
            "type": "iptables",
            "summary": ipt.splitlines()[:20],
        }

    return {"type": "none"}


# --------------------------------------------------
# Firewall (FULL)
# --------------------------------------------------

def get_firewall_rules_full():
    nft = run_cmd("nft list ruleset")
    if nft:
        return {"type": "nftables", "rules": nft}

    ufw = run_cmd("ufw status numbered")
    if ufw:
        return {"type": "ufw", "rules": ufw}

    ipt = run_cmd("iptables -L -n -v")
    if ipt:
        return {"type": "iptables", "rules": ipt}

    return {"type": "none", "rules": None}


# --------------------------------------------------
# FULL EXPORT
# --------------------------------------------------

def export_full():
    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",

        "system": {
            "os": platform.system(),
            "distribution": read_file("/etc/os-release"),
            "kernel": platform.release(),
            "hostname": platform.node(),
            "virtualization": run_cmd("systemd-detect-virt"),
        },

        "hardware": {
            "cpu_model": get_cpu_model(),
            "cpu_cores": run_cmd("nproc"),
            "ram": get_ram(),
            "disk": run_cmd("lsblk -o NAME,FSTYPE,SIZE,MOUNTPOINT"),
        },

        "network": {
            "interfaces": run_cmd("ip -br a"),
            "routes": run_cmd("ip route"),
            "dns": read_file("/etc/resolv.conf"),
            "public_ip": run_cmd("curl -s https://ipinfo.io/ip"),
            "wireguard": run_cmd("ip -br a | grep wg0"),
            "all_listen_ports": get_all_ports_combined(),
        },

        "docker": {
            "version": run_cmd("docker --version"),
            "info": run_cmd("docker info"),
            "containers": get_docker_containers(),
            "docker_ports": get_docker_ports(),
        },

        "nginx": {
            "version": get_nginx_version(),
            "modules": get_nginx_modules(),
            "enabled_sites": get_nginx_enabled_sites(),
            "listen_ports": get_nginx_ports(),
            "proxy_upstreams": get_nginx_upstreams(),
        },

        "packages": {
            "dpkg_list": run_cmd("dpkg -l"),
            "package_count": run_cmd("dpkg -l | wc -l"),
        },

        "services": {
            "running": run_cmd("systemctl --type=service --state=running"),
        },

        "languages": {
            "python": run_cmd("python3 --version"),
            "php": run_cmd("php -v"),
            "node": get_node_version(),
            "java": run_cmd("java -version"),
        },

        "mounts": run_cmd("mount"),
        "environment_vars": dict(os.environ),
        "firewall": get_firewall_rules_full(),
    }


# --------------------------------------------------
# AI EXPORT
# --------------------------------------------------

def export_ai():
    docker_networks_raw = run_cmd("docker network ls --format '{{.Name}}'")
    docker_networks = docker_networks_raw.splitlines() if docker_networks_raw else []

    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",

        "system": {
            "os": platform.system(),
            "distribution": read_file("/etc/os-release"),
            "kernel": platform.release(),
            "hostname": platform.node(),
            "virtualization": run_cmd("systemd-detect-virt"),
        },

        "hardware": {
            "cpu_model": get_cpu_model(),
            "cpu_cores": run_cmd("nproc"),
            "ram": get_ram(),
            "disk_layout": run_cmd("lsblk -o NAME,SIZE | grep -v loop"),
        },

        "network": {
            "public_ip": run_cmd("curl -s https://ipinfo.io/ip"),
            "main_interface": run_cmd("ip -br a | grep UP | head -n 1"),
            "docker_networks": docker_networks,
            "wireguard": run_cmd("ip -br a | grep wg0"),
            "all_listen_ports": get_all_ports_combined(),
        },

        "docker": {
            "version": run_cmd("docker --version"),
            "containers": get_docker_containers(),
            "docker_ports": get_docker_ports(),
        },

        "nginx": {
            "version": get_nginx_version(),
            "modules": get_nginx_modules(),
            "enabled_sites": get_nginx_enabled_sites(),
            "listen_ports": get_nginx_ports(),
            "proxy_upstreams": get_nginx_upstreams(),
        },

        "software": {
            "important_packages": {
                "docker": run_cmd("docker --version"),
                "git": run_cmd("git --version"),
                "python": run_cmd("python3 --version"),
                "php": run_cmd("php -v | head -n 1"),
                "node": get_node_version(),
            },
            "package_count": run_cmd("dpkg -l | wc -l"),
        },

        "services": {
            "running_top20": run_cmd(
                "systemctl --type=service --state=running | head -n 20"
            ),
        },

        "firewall": get_firewall_rules_ai(),
    }


# --------------------------------------------------
# Menu
# --------------------------------------------------

def main():
    print("Select output mode:")
    print("1) Full System Dump (FULL)")
    print("2) AI-Optimized Dump (AI)")

    choice = input("Choose 1 or 2: ").strip()

    if choice == "1":
        data = export_full()
    elif choice == "2":
        data = export_ai()
    else:
        print("Invalid choice.")
        return

    print(json.dumps(data, indent=4))


if __name__ == "__main__":
    main()