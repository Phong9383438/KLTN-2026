variable "edge_node_user" {
  description = "SSH username on the Edge device (Raspberry Pi)"
  type        = string
  default     = "admin"
}

variable "edge_node_ip" {
  description = "Tailscale IP of the target Edge device"
  type        = string
}

variable "edge_ssh_port" {
  description = "SSH management port on the Edge device (22 or 22222)"
  type        = number
  default     = 22222
}

variable "honeypot_subnet" {
  description = "Isolated Docker subnet for honeypot traffic"
  type        = string
  default     = "10.10.10.0/24"
}

variable "honeypot_ip" {
  description = "Static IP assigned to Cowrie container inside honey_net"
  type        = string
  default     = "10.10.10.2"
}

variable "cowrie_external_port" {
  description = "Host port mapped to Cowrie SSH trap (internal 2222)"
  type        = number
  default     = 2222
}

variable "cowrie_log_host_path" {
  description = "Host directory on Edge Node storing Cowrie logs (empty = auto /home/<user>/kltn/edge-telemetry/honeypot/cowrie-logs)"
  type        = string
  default     = ""
}
