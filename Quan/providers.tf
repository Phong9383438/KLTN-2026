terraform {
  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 4.6.0"
    }
  }
}

# Ket noi Docker Engine cuc bo tren thiet bi bien (Raspberry Pi).
# Luu y: Phia Server (KLTN-2026-main/providers.tf) ket noi tu xa toi chinh
# Docker socket nay qua SSH: ssh://admin@192.168.137.22:22222
provider "docker" {
  host = "unix:///var/run/docker.sock"
}
