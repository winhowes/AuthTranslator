# Quick start using the Docker provider to run AuthTranslator locally

terraform {
  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 4.0"
    }
  }
  required_version = ">= 1.0"
}

provider "docker" {}

variable "container_image" {
  type        = string
  description = "Container image to run"
  default     = "ghcr.io/winhowes/authtranslator:latest"
}

variable "config_dir" {
  description = "Directory of configuration files. Use an empty string for a self-configured image."
  type        = string
  default     = null
}

variable "bind_ip" {
  description = "Host address to publish port 8080 on"
  type        = string
  default     = "127.0.0.1"
}

locals {
  config_dir = var.config_dir == null ? "${path.module}/conf" : var.config_dir
}

resource "docker_image" "authtranslator" {
  name = var.container_image
}

resource "docker_container" "authtranslator" {
  image = docker_image.authtranslator.image_id
  name  = "authtranslator"

  command = local.config_dir == "" ? null : [
    "-config=/conf/config.yaml",
    "-allowlist=/conf/allowlist.yaml",
    "-denylist=/conf/denylist.yaml",
    "-watch",
  ]

  dynamic "volumes" {
    for_each = local.config_dir == "" ? [] : [local.config_dir]
    content {
      host_path      = abspath(volumes.value)
      container_path = "/conf"
      read_only      = true
    }
  }

  ports {
    ip       = var.bind_ip
    internal = 8080
    external = 8080
  }
}
