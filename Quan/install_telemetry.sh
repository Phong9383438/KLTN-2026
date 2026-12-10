#!/bin/bash
set -euo pipefail

# Kiem tra IP Wazuh Manager (Server/Controller mac dinh 192.168.137.22)
WAZUH_MANAGER="${1:-192.168.137.22}"
ARCH="$(uname -m)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_USER="${SUDO_USER:-$USER}"
USER_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
HONEYPOT_DIR="$USER_HOME/kltn/edge-telemetry/honeypot"
COWRIE_LOG_DIR="$HONEYPOT_DIR/cowrie-logs"
THREAT_DB_PATH="$HONEYPOT_DIR/threat_memory.db"
OSSEC_CONF="/var/ossec/etc/ossec.conf"
OVS_BRIDGE="${OVS_BRIDGE:-br-edge}"
# Tuan 3 (test tinh doc lap): chay voi DEPLOY_STATIC_COWRIE=true
# Tuan 6+ (tich hop Server KLTN-2026-main/deploy_deception.yml): de mac dinh false
DEPLOY_STATIC_COWRIE="${DEPLOY_STATIC_COWRIE:-false}"

if [ "$TARGET_USER" != "admin" ]; then
    echo "[!] CANH BAO: User hien tai la '$TARGET_USER'. Phia Server (KLTN-2026-main)"
    echo "    mac dinh SSH va mount log voi user 'admin' (/home/admin/...)."
    echo "    Neu dung user '$TARGET_USER', hay cap nhat lai inventory.yml, terraform.tfvars va main.tf ben Server."
fi

echo "=================================================="
echo "[+] BAT DAU TU DONG HOA TELEMETRY & EDGE NODE"
echo "    - Kien truc he thong : $ARCH"
echo "    - Target Manager     : $WAZUH_MANAGER"
echo "    - User               : $TARGET_USER"
echo "    - Honeypot Dir       : $HONEYPOT_DIR"
echo "    - Cowrie Log Dir     : $COWRIE_LOG_DIR"
echo "    - RAG Threat DB      : $THREAT_DB_PATH"
echo "    - Static Cowrie      : $DEPLOY_STATIC_COWRIE"
echo "=================================================="

# 1. CAP NHAT HE THONG & CAI DOCKER, SURICATA, OVS, PYTHON ENV
echo "[1/7] Cai dat cac goi phu thuoc, Suricata, Open vSwitch, Docker va Python..."
sudo apt-get update -y
sudo apt-get install -y \
    curl gnupg apt-transport-https lsb-release jq sqlite3 \
    suricata suricata-update openvswitch-switch docker.io python3 python3-pip python3-venv

# Dam bao user admin chay sudo khong can mat khau cho Ansible become: yes tu Server
if [ "$TARGET_USER" != "root" ]; then
    echo "$TARGET_USER ALL=(ALL) NOPASSWD: ALL" | sudo tee "/etc/sudoers.d/90-${TARGET_USER}-nopasswd" >/dev/null
    sudo chmod 440 "/etc/sudoers.d/90-${TARGET_USER}-nopasswd"
fi

# Ho tro ca Ubuntu 22.04 (docker-compose v1) va Ubuntu 24.04 / Pi 4 (docker compose v2)
if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD="docker compose"
elif sudo apt-get install -y docker-compose-v2 >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD="docker compose"
else
    sudo apt-get install -y docker-compose
    COMPOSE_CMD="docker-compose"
fi
echo "    - Docker Compose su dung: $COMPOSE_CMD"

sudo systemctl enable --now docker
sudo usermod -aG docker "$TARGET_USER" || true

# 2. KHOI TAO OPEN VSWITCH BRIDGE (PHUC VU BE LUONG & GUARDRAIL DROP TU SERVER)
echo "[2/7] Cau hinh Open vSwitch bridge ($OVS_BRIDGE)..."
sudo systemctl enable --now openvswitch-switch
sudo ovs-vsctl --may-exist add-br "$OVS_BRIDGE"

# 3. CAU HINH SURICATA IDS
echo "[3/7] Cau hinh Suricata..."
NET_IFACE="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
NET_IFACE="${NET_IFACE:-eth0}"
echo "    - Giao dien mang mac dinh phat hien duoc: $NET_IFACE"

if [ ! -f /etc/suricata/suricata.yaml.bak ]; then
    sudo cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.bak
else
    sudo cp /etc/suricata/suricata.yaml.bak /etc/suricata/suricata.yaml
fi
sudo sed -i "s/interface: eth0/interface: $NET_IFACE/g" /etc/suricata/suricata.yaml
sudo suricata-update || true
sudo systemctl enable --now suricata
sudo systemctl restart suricata

# 4. DOI CONG SSH THAT TU 22 SANG 22222 (KHOP VOI KLTN-2026-main/inventory.yml & providers.tf)
echo "[4/7] Cau hinh doi cong SSH that sang 22222..."
if [ ! -f /etc/ssh/sshd_config.bak ]; then
    sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
fi

if command -v ufw >/dev/null 2>&1 && sudo ufw status | grep -q "Status: active"; then
    sudo ufw allow 22222/tcp || true
    sudo ufw allow 2222/tcp || true
    sudo ufw allow 22/tcp || true
    sudo ufw allow 23/tcp || true
fi

sudo sed -i '/^[#[:space:]]*Port[[:space:]]/d' /etc/ssh/sshd_config
if [ -d /etc/ssh/sshd_config.d ]; then
    sudo find /etc/ssh/sshd_config.d -maxdepth 1 -type f -name '*.conf' -exec sed -i '/^[#[:space:]]*Port[[:space:]]/d' {} +
    echo "Port 22222" | sudo tee /etc/ssh/sshd_config.d/99-kltn-ssh-port.conf >/dev/null
else
    echo "Port 22222" | sudo tee -a /etc/ssh/sshd_config >/dev/null
fi

sudo sshd -t

if systemctl list-unit-files | grep -q '^ssh\.socket'; then
    sudo systemctl disable --now ssh.socket 2>/dev/null || true
fi
sudo systemctl enable --now ssh.service
sudo systemctl restart ssh.service

if ss -tlnp 2>/dev/null | grep -qE ':22[[:space:]]'; then
    echo "[!] CANH BAO: Cong 22 van dang bi chiem sau khi doi SSH sang 22222!"
    ss -tlnp | grep -E ':22[[:space:]]' || true
    exit 1
fi

# 5. CHUAN BI THU MUC LOG, PRE-PULL COWRIE IMAGE & CAI PYTHON AI PROXY + RAG
echo "[5/7] Chuan bi Cowrie log dir, Python venv va AI Proxy + RAG..."
mkdir -p "$COWRIE_LOG_DIR"
# Container cowrie/cowrie chay UID 999, can quyen ghi vao cowrie-logs
chmod 777 "$COWRIE_LOG_DIR"
touch "$COWRIE_LOG_DIR/processed_commands.json" "$COWRIE_LOG_DIR/cowrie.json"
chmod 666 "$COWRIE_LOG_DIR/processed_commands.json" "$COWRIE_LOG_DIR/cowrie.json"

for f in cowrie_proxy.py threat_rag.py ttps_monitored.json requirements.txt; do
    if [ -f "$SCRIPT_DIR/$f" ] && [ "$SCRIPT_DIR/$f" != "$HONEYPOT_DIR/$f" ]; then
        cp "$SCRIPT_DIR/$f" "$HONEYPOT_DIR/$f"
    fi
done

# Tu dong nhan IP LAN cua Edge Node (vd 192.168.137.101, 192.168.137.102) cho cowrie_proxy.py
EDGE_HOST_IP_CIDR="$(ip -4 -o addr show dev "$NET_IFACE" 2>/dev/null | awk '{print $4; exit}')"
EDGE_HOST_IP_CIDR="${EDGE_HOST_IP_CIDR:-192.168.137.101/24}"
EDGE_NODE_NAME="$(hostname)"

if [ -f "$SCRIPT_DIR/.env" ] && [ ! -f "$HONEYPOT_DIR/.env" ]; then
    cp "$SCRIPT_DIR/.env" "$HONEYPOT_DIR/.env"
elif [ ! -f "$HONEYPOT_DIR/.env" ]; then
    cat <<EOF > "$HONEYPOT_DIR/.env"
# Dien Anthropic Claude API key cua ban vao day truoc khi chay cowrie-proxy.service
ANTHROPIC_API_KEY=
CLAUDE_MODEL=claude-haiku-4-5
USE_REMOTE_EMBEDDINGS=false
EDGE_HOSTNAME=$EDGE_NODE_NAME
EDGE_IP_CIDR=$EDGE_HOST_IP_CIDR
THREAT_DB_PATH=$THREAT_DB_PATH
ENABLE_HTTP_BRIDGE=false
EOF
fi

python3 -m venv "$HONEYPOT_DIR/.venv"
"$HONEYPOT_DIR/.venv/bin/pip" install --upgrade pip
if [ -f "$HONEYPOT_DIR/requirements.txt" ]; then
    "$HONEYPOT_DIR/.venv/bin/pip" install -r "$HONEYPOT_DIR/requirements.txt"
else
    "$HONEYPOT_DIR/.venv/bin/pip" install anthropic pydantic python-dotenv
fi

chown -R "$TARGET_USER:$TARGET_USER" "$HONEYPOT_DIR"
chmod 600 "$HONEYPOT_DIR/.env"
chmod 777 "$COWRIE_LOG_DIR"
chmod 666 "$COWRIE_LOG_DIR/processed_commands.json" "$COWRIE_LOG_DIR/cowrie.json"

# Pre-pull image de Server (Terraform) spin-up nhanh khi co tan cong
echo "    - Pre-pulling cowrie/cowrie:latest..."
sudo docker pull cowrie/cowrie:latest || true

if [ "$DEPLOY_STATIC_COWRIE" = "true" ]; then
    echo "    - Khoi chay Cowrie o che do tinh (Tuan 3 test - port 2222:2222)..."
    cat <<EOF > "$HONEYPOT_DIR/docker-compose.yml"
services:
  cowrie:
    image: cowrie/cowrie:latest
    container_name: honeypot-cowrie
    restart: unless-stopped
    ports:
      - "2222:2222"
    volumes:
      - ./cowrie-logs:/cowrie/cowrie-git/var/log/cowrie
EOF
    cd "$HONEYPOT_DIR"
    sudo $COMPOSE_CMD down 2>/dev/null || true
    sudo $COMPOSE_CMD up -d
fi

# Tao systemd service cho AI Cowrie Proxy + RAG
sudo tee /etc/systemd/system/cowrie-proxy.service >/dev/null <<EOF
[Unit]
Description=AI-Powered Cowrie Honeypot Command Proxy with Local RAG
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$TARGET_USER
WorkingDirectory=$HONEYPOT_DIR
EnvironmentFile=-$HONEYPOT_DIR/.env
Environment="COWRIE_LOG_DIR=$COWRIE_LOG_DIR"
Environment="THREAT_DB_PATH=$THREAT_DB_PATH"
ExecStart=$HONEYPOT_DIR/.venv/bin/python $HONEYPOT_DIR/cowrie_proxy.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# 6. CAI DAT WAZUH AGENT (HO TRO CA AMD64 & ARM64)
echo "[6/7] Cai dat Wazuh Agent..."
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh-keyring.gpg --yes
echo "deb [signed-by=/usr/share/keyrings/wazuh-keyring.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list >/dev/null
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-agent

# 7. CAU HINH WAZUH AGENT DAY LOG TAP TRUNG VE WAZUH MANAGER (TUAN 2)
echo "[7/7] Cau hinh ossec.conf day eve.json, cowrie.json va processed_commands.json..."
if [ ! -f "${OSSEC_CONF}.bak" ]; then
    sudo cp "$OSSEC_CONF" "${OSSEC_CONF}.bak"
fi

sudo python3 - "$OSSEC_CONF" "$WAZUH_MANAGER" "$COWRIE_LOG_DIR" <<'PYEOF'
import re
import sys

conf_path, manager_ip, cowrie_log_dir = sys.argv[1:4]
with open(conf_path, "r", encoding="utf-8") as f:
    raw = f.read()

raw = re.sub(r"<address>.*?</address>", f"<address>{manager_ip}</address>", raw, count=1)

log_paths = [
    "/var/log/suricata/eve.json",
    f"{cowrie_log_dir}/cowrie.json",
    f"{cowrie_log_dir}/processed_commands.json",
]

blocks_to_add = []
for path in log_paths:
    if path not in raw:
        blocks_to_add.append(
            f"  <localfile>\n    <log_format>json</log_format>\n    <location>{path}</location>\n  </localfile>"
        )

if blocks_to_add:
    insertion = "\n".join(blocks_to_add) + "\n</ossec_config>"
    idx = raw.rfind("</ossec_config>")
    if idx != -1:
        raw = raw[:idx] + insertion + raw[idx + len("</ossec_config>"):]

with open(conf_path, "w", encoding="utf-8") as f:
    f.write(raw)
PYEOF

sudo systemctl daemon-reload
sudo systemctl enable --now cowrie-proxy.service
sudo systemctl enable wazuh-agent
sudo systemctl restart wazuh-agent

echo "=================================================="
echo "[SUCCESS] HOAN TAT CAU HINH THIET BI BIEN! ($ARCH)"
echo "1. SSH quan tri da chuyen sang Port: 22222 (khop KLTN-2026-main/inventory.yml)"
echo "2. Open vSwitch bridge san sang: $OVS_BRIDGE"
echo "3. Image cowrie/cowrie:latest da duoc pre-pull cho Terraform tu Server"
echo "4. Thu muc log chung: $COWRIE_LOG_DIR"
echo "5. Threat Memory RAG SQLite DB: $THREAT_DB_PATH"
echo "6. Dich vu AI Proxy: sudo systemctl status cowrie-proxy"
echo "   Luu y: Dien ANTHROPIC_API_KEY vao $HONEYPOT_DIR/.env roi restart cowrie-proxy"
echo "7. Log day tap trung ve Wazuh Manager ($WAZUH_MANAGER):"
echo "   - /var/log/suricata/eve.json"
echo "   - $COWRIE_LOG_DIR/cowrie.json"
echo "   - $COWRIE_LOG_DIR/processed_commands.json (AI SOC Log)"
echo "=================================================="
