terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.0"
    }
  }
  required_version = ">= 1.0"
}

provider "google" {
  project = var.gcp_project
  region  = var.gcp_region
}

locals {
  redis_args = var.redis_address_ref != "" ? ["-redis-addr-ref", var.redis_address_ref] : (
    var.redis_address != "" ? ["-redis-addr", var.redis_address] : []
  )
  container_args = concat(
    ["-config", var.config_path, "-allowlist", var.allowlist_path, "-denylist", var.denylist_path],
    local.redis_args,
    var.redis_ca != "" ? ["-redis-ca", var.redis_ca] : []
  )
}

resource "google_cloud_run_service" "this" {
  name     = "auth-translator"
  location = var.gcp_region

  template {
    spec {
      containers {
        image = var.container_image
        ports {
          name           = "http1"
          container_port = 8080
        }
        args = local.container_args
      }
    }
  }

  traffic {
    percent         = 100
    latest_revision = true
  }
}
