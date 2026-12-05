#!/bin/bash
set -euo pipefail

# Kiểm tra IP Wazuh Manager truyền vào
if [ -z "${1:-}" ]; then
    echo "[!] LỖI: Vui lòng truyền IP Tailscale (hoặc LAN) của Wazuh Manager!"
    echo "    Cú pháp: sudo bash install_telemetry.sh <IP_WAZUH_MANAGER>"
    exit 1
fi

WAZUH_MANAGER="$1"
ARCH="$(uname -m)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_USER="${SUDO_USER:-$USER}"
USER_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
HONEYPOT_DIR="$USER_HOME/kltn/edge-telemetry/honeypot"
OSSEC_CONF="/var/ossec/etc/ossec.conf"

echo "=================================================="
echo "[+] BẮT ĐẦU TỰ ĐỘNG HÓA TELEMETRY & HONEYPOT"
echo "    - Kiến trúc hệ thống : $ARCH"
echo "    - Target Manager     : $WAZUH_MANAGER"
echo "    - User               : $TARGET_USER"
echo "    - Honeypot Dir       : $HONEYPOT_DIR"
echo "=================================================="

# 1. CẬP NHẬT HỆ THỐNG & CÀI DOCKER, SURICATA, PYTHON ENV
echo "[1/6] Cài đặt các gói phụ thuộc, Suricata, Docker và Python..."
sudo apt-get update -y
sudo apt-get install -y \
    curl gnupg apt-transport-https lsb-release jq \
    suricata docker.io python3 python3-pip python3-venv

# Hỗ trợ cả Ubuntu 22.04 (docker-compose v1) và Ubuntu 24.04 / Pi 4 (docker compose v2)
if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD="docker compose"
elif sudo apt-get install -y docker-compose-v2 >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD="docker compose"
else
    sudo apt-get install -y docker-compose
    COMPOSE_CMD="docker-compose"
fi
echo "    - Docker Compose sử dụng: $COMPOSE_CMD"

sudo systemctl enable --now docker
sudo usermod -aG docker "$TARGET_USER" || true

# 2. CẤU HÌNH SURICATA IDS
echo "[2/6] Cấu hình Suricata..."
NET_IFACE="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
NET_IFACE="${NET_IFACE:-eth0}"
echo "    - Giao diện mạng mặc định phát hiện được: $NET_IFACE"

if [ ! -f /etc/suricata/suricata.yaml.bak ]; then
    sudo cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.bak
fi
sudo sed -i "s/interface: eth0/interface: $NET_IFACE/g" /etc/suricata/suricata.yaml
sudo suricata-update || true
sudo systemctl enable --now suricata
sudo systemctl restart suricata

# 3. ĐỔI CỔNG SSH THẬT TỪ 22 SANG 22222 (AN TOÀN CHO UBUNTU VM & PI 4)
echo "[3/6] Cấu hình đổi cổng SSH thật sang 22222..."
if [ ! -f /etc/ssh/sshd_config.bak ]; then
    sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
fi

# Mở firewall trước nếu UFW đang bật để tránh mất kết nối SSH
if command -v ufw >/dev/null 2>&1 && sudo ufw status | grep -q "Status: active"; then
    sudo ufw allow 22222/tcp || true
    sudo ufw allow 22/tcp || true
    sudo ufw allow 23/tcp || true
fi

# Xóa các dòng Port cũ trong sshd_config và sshd_config.d để không bị giữ lại port 22
sudo sed -i '/^[#[:space:]]*Port[[:space:]]/d' /etc/ssh/sshd_config
if [ -d /etc/ssh/sshd_config.d ]; then
    sudo find /etc/ssh/sshd_config.d -maxdepth 1 -type f -name '*.conf' -exec sed -i '/^[#[:space:]]*Port[[:space:]]/d' {} +
    echo "Port 22222" | sudo tee /etc/ssh/sshd_config.d/99-kltn-ssh-port.conf >/dev/null
else
    echo "Port 22222" | sudo tee -a /etc/ssh/sshd_config >/dev/null
fi

# Kiểm tra cú pháp cấu hình SSH trước khi restart
sudo sshd -t

# Tắt ssh.socket (Ubuntu 22.10+ / 24.04) để giải phóng port 22 cho Cowrie
if systemctl list-unit-files | grep -q '^ssh\.socket'; then
    sudo systemctl disable --now ssh.socket 2>/dev/null || true
fi
sudo systemctl enable --now ssh.service
sudo systemctl restart ssh.service

if ss -tlnp 2>/dev/null | grep -qE ':22[[:space:]]'; then
    echo "[!] CẢNH BÁO: Cổng 22 vẫn đang bị chiếm sau khi đổi SSH sang 22222!"
    ss -tlnp | grep -E ':22[[:space:]]' || true
    exit 1
fi

# 4. TỰ ĐỘNG DỰNG COWRIE HONEYPOT & ĐỒNG BỘ FILE PROXY AI
echo "[4/6] Khởi tạo Cowrie Honeypot và môi trường Python AI Proxy..."
mkdir -p "$HONEYPOT_DIR/cowrie-logs"
# Container cowrie/cowrie chạy UID 999, cần quyền ghi vào cowrie-logs
chmod 777 "$HONEYPOT_DIR/cowrie-logs"
touch "$HONEYPOT_DIR/cowrie-logs/processed_commands.json"
chmod 666 "$HONEYPOT_DIR/cowrie-logs/processed_commands.json"

# Đồng bộ cowrie_proxy.py, requirements.txt và .env (nếu có) vào $HONEYPOT_DIR để khớp BASE_DIR/cowrie-logs
for f in cowrie_proxy.py requirements.txt; do
    if [ -f "$SCRIPT_DIR/$f" ] && [ "$SCRIPT_DIR/$f" != "$HONEYPOT_DIR/$f" ]; then
        cp "$SCRIPT_DIR/$f" "$HONEYPOT_DIR/$f"
    fi
done
if [ -f "$SCRIPT_DIR/.env" ] && [ ! -f "$HONEYPOT_DIR/.env" ]; then
    cp "$SCRIPT_DIR/.env" "$HONEYPOT_DIR/.env"
fi

if [ -f "$HONEYPOT_DIR/requirements.txt" ]; then
    python3 -m venv "$HONEYPOT_DIR/.venv"
    "$HONEYPOT_DIR/.venv/bin/pip" install --upgrade pip
    "$HONEYPOT_DIR/.venv/bin/pip" install -r "$HONEYPOT_DIR/requirements.txt"
fi
chown -R "$TARGET_USER:$TARGET_USER" "$HONEYPOT_DIR"
chmod 777 "$HONEYPOT_DIR/cowrie-logs"
chmod 666 "$HONEYPOT_DIR/cowrie-logs/processed_commands.json"

cat <<EOF > "$HONEYPOT_DIR/docker-compose.yml"
version: '3.8'
services:
  cowrie:
    image: cowrie/cowrie:latest
    container_name: cowrie_honeypot
    restart: always
    ports:
      - "22:2222"
      - "23:2223"
    volumes:
      - ./cowrie-logs:/cowrie/cowrie-git/var/log/cowrie
EOF

cd "$HONEYPOT_DIR"
sudo $COMPOSE_CMD down 2>/dev/null || true
sudo $COMPOSE_CMD up -d

# 5. CÀI ĐẶT WAZUH AGENT (HỖ TRỢ CẢ AMD64 & ARM64)
echo "[5/6] Cài đặt Wazuh Agent..."
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh-keyring.gpg --yes
echo "deb [signed-by=/usr/share/keyrings/wazuh-keyring.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list >/dev/null
sudo apt-get update -y
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-agent

# 6. CẤU HÌNH WAZUH AGENT ĐỌC LOG SURICATA, COWRIE & AI SOC LOG
echo "[6/6] Cấu hình ossec.conf đẩy eve.json, cowrie.json và processed_commands.json..."
if [ ! -f "${OSSEC_CONF}.bak" ]; then
    sudo cp "$OSSEC_CONF" "${OSSEC_CONF}.bak"
fi

# Cập nhật IP Wazuh Manager và chèn các <localfile> an toàn bằng Python (chỉ chèn 1 lần)
sudo python3 - "$OSSEC_CONF" "$WAZUH_MANAGER" "$HONEYPOT_DIR" <<'PYEOF'
import re
import sys

conf_path, manager_ip, honeypot_dir = sys.argv[1:4]
with open(conf_path, "r", encoding="utf-8") as f:
    raw = f.read()

# Cập nhật <address> của Wazuh Manager
raw = re.sub(r"<address>.*?</address>", f"<address>{manager_ip}</address>", raw, count=1)

log_paths = [
    "/var/log/suricata/eve.json",
    f"{honeypot_dir}/cowrie-logs/cowrie.json",
    f"{honeypot_dir}/cowrie-logs/processed_commands.json",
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
sudo systemctl enable wazuh-agent
sudo systemctl restart wazuh-agent

echo "=================================================="
echo "[SUCCESS] HOÀN TẤT TỰ ĐỘNG HÓA! ($ARCH)"
echo "1. SSH thật đã chuyển sang Port: 22222 (hãy mở phiên SSH mới trên port 22222 trước khi thoát phiên cũ)"
echo "2. Port 22 & 23 hiện tại là BẪY HONEYPOT COWRIE"
echo "3. Log đẩy về Wazuh Manager ($WAZUH_MANAGER):"
echo "   - /var/log/suricata/eve.json"
echo "   - $HONEYPOT_DIR/cowrie-logs/cowrie.json"
echo "   - $HONEYPOT_DIR/cowrie-logs/processed_commands.json (AI SOC Log)"
echo "4. Môi trường Python AI Proxy: $HONEYPOT_DIR/.venv"
echo "=================================================="
