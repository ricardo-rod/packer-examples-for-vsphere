##################################################################################
# VARIABLES
##################################################################################

# Credentials

variable "vsphere_server" {
  type = string
}

variable "vsphere_username" {
  type      = string
  sensitive = true
}

variable "vsphere_password" {
  type      = string
  sensitive = true
}

variable "definitive_username" {
  type        = string
  description = "Username created by cloud-init for definitive key-based access."

  validation {
    condition = (
      can(regex("^[a-z_][a-z0-9_-]*[$]?$", var.definitive_username)) &&
      !contains(["root", "packer", "ansible"], var.definitive_username)
    )
    error_message = "The definitive username must be a valid, non-bootstrap Linux username."
  }
}

variable "definitive_ssh_public_key" {
  type        = string
  description = "Trusted SSH public key authorized for the definitive user."
  sensitive   = true
}

variable "vsphere_insecure" {
  type    = bool
  default = false
}

# vSphere Settings

variable "vsphere_datacenter" {
  type = string
}

variable "vsphere_cluster" {
  type = string
}

variable "vsphere_datastore" {
  type = string
}

variable "vsphere_folder" {
  type = string
}

variable "vsphere_network" {
  type = string
}

variable "vsphere_template" {
  type = string
}

# Virtual Machine Settings

variable "vm_name" {
  type = string
}

variable "vm_cpus" {
  type = number
}

variable "vm_memory" {
  type = number
}

variable "vm_firmware" {
  type = string
}

variable "vm_efi_secure_boot_enabled" {
  type = bool
}

variable "vm_network_device" {
  type        = string
  description = "Guest network interface configured by cloud-init."
  default     = "ens192"
}

variable "vm_ipv4_cidr" {
  type        = string
  description = "Static IPv4 address in CIDR notation."

  validation {
    condition     = can(cidrnetmask(var.vm_ipv4_cidr))
    error_message = "The IPv4 address must use valid CIDR notation."
  }
}

variable "vm_ipv4_gateway" {
  type        = string
  description = "IPv4 default gateway."

  validation {
    condition     = can(cidrnetmask("${var.vm_ipv4_gateway}/32"))
    error_message = "The IPv4 gateway must be a valid IPv4 address."
  }
}

variable "vm_ipv6_cidr" {
  type        = string
  description = "Static IPv6 address in CIDR notation."

  validation {
    condition     = can(cidrhost(var.vm_ipv6_cidr, 0)) && strcontains(var.vm_ipv6_cidr, ":")
    error_message = "The IPv6 address must use valid CIDR notation."
  }
}

variable "vm_ipv6_gateway" {
  type        = string
  description = "IPv6 default gateway."

  validation {
    condition     = can(cidrhost("${var.vm_ipv6_gateway}/128", 0)) && strcontains(var.vm_ipv6_gateway, ":")
    error_message = "The IPv6 gateway must be a valid IPv6 address."
  }
}
