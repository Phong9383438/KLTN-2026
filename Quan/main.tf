# Cau hinh Terraform du phong / test cuc bo tren thiet bi bien (Edge Node).
# Dong bo ten container, subnet, port va thu muc log voi phia Server (KLTN-2026-main/main.tf)
# va install_telemetry.sh / cowrie_proxy.py.
#
# QUAN TRONG:
# Trong kien truc chinh (Server KLTN-2026-main/deploy_deception.yml dieu khien qua SSH),
# KHONG chay song song `terraform apply` o day voi `terraform apply` tren Server,
# tranh loi trung network `honey_net` va trung container `honeypot-cowrie`.

variable "edge_node_user" {
  description = "System user on the Edge device (must match KLTN-2026-main/terraform.tfvars)"
  type        = string
  default     = "admin"
}

variable "cowrie_log_dir" {
  description = "Host directory storing Cowrie logs and AI SOC output"
  type        = string
  default     = ""
}

locals {
  resolved_log_dir = var.cowrie_log_dir != "" ? var.cowrie_log_dir : "/home/${var.edge_node_user}/kltn/edge-telemetry/honeypot/cowrie-logs"
}

resource "docker_network" "deception_net" {
  name = "honey_net"
  ipam_config {
    subnet = "10.10.10.0/24"
  }
}

resource "docker_container" "honeypot_cowrie" {
  name    = "honeypot-cowrie"
  image   = "cowrie/cowrie:latest"
  restart = "unless-stopped"

  networks_advanced {
    name         = docker_network.deception_net.name
    ipv4_address = "10.10.10.2"
  }

  # Khop voi OVS redirect (--port 2222) trong KLTN-2026-main/deploy_deception.yml
  ports {
    internal = 2222
    external = 2222
  }

  # Khop voi COWRIE_LOG_DIR trong install_telemetry.sh va cowrie_proxy.py
  volumes {
    host_path      = local.resolved_log_dir
    container_path = "/cowrie/cowrie-git/var/log/cowrie"
  }
}
