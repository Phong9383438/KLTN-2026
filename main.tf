locals {
  resolved_log_dir = (
    var.cowrie_log_host_path != ""
    ? var.cowrie_log_host_path
    : "/home/${var.edge_node_user}/kltn/edge-telemetry/honeypot/cowrie-logs"
  )
}

resource "docker_network" "deception_net" {
  name = "honey_net"
  ipam_config {
    subnet = var.honeypot_subnet
  }
}

resource "docker_container" "honeypot_cowrie" {
  name    = "honeypot-cowrie"
  image   = "cowrie/cowrie:latest"
  restart = "unless-stopped"

  networks_advanced {
    name         = docker_network.deception_net.name
    ipv4_address = var.honeypot_ip
  }

  ports {
    internal = 2222
    external = var.cowrie_external_port
  }

  volumes {
    host_path      = local.resolved_log_dir
    container_path = "/cowrie/cowrie-git/var/log/cowrie"
  }
}
