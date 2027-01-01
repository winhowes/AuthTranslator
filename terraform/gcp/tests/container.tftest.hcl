mock_provider "google" {}

variables {
  gcp_project     = "test-project"
  gcp_region      = "us-central1"
  container_image = "example.org/authtranslator:test"
}

run "default_container" {
  command = plan
  assert {
    condition     = google_cloud_run_service.this.template[0].spec[0].containers[0].ports[0].container_port == 8080 && google_cloud_run_service.this.template[0].spec[0].containers[0].image == var.container_image
    error_message = "The service should expose the proxy on TCP port 8080."
  }
  assert {
    condition     = tolist(google_cloud_run_service.this.template[0].spec[0].containers[0].args) == tolist(["-config", "config.yaml", "-allowlist", "allowlist.yaml", "-denylist", "denylist.yaml"])
    error_message = "The command must match the image entrypoint and include all policy flags."
  }
}

run "custom_paths_and_redis" {
  command = plan
  variables {
    config_path    = "/cfg/settings.yaml"
    allowlist_path = "/cfg/allow.yaml"
    denylist_path  = "/cfg/deny.yaml"
    redis_address  = "cache:6379"
    redis_ca       = "/etc/certs/ca.pem"
  }
  assert {
    condition = tolist(google_cloud_run_service.this.template[0].spec[0].containers[0].args) == tolist([
      "-config", var.config_path, "-allowlist", var.allowlist_path, "-denylist", var.denylist_path,
      "-redis-addr", var.redis_address, "-redis-ca", var.redis_ca
    ])
    error_message = "Custom policy locations and Redis flags should reach AuthTranslator."
  }
}

run "redis_reference" {
  command = plan
  variables {
    redis_address     = "cache:6379"
    redis_address_ref = "env:REDIS_URL"
  }
  assert {
    condition = tolist(google_cloud_run_service.this.template[0].spec[0].containers[0].args) == tolist([
      "-config", "config.yaml", "-allowlist", "allowlist.yaml", "-denylist", "denylist.yaml",
      "-redis-addr-ref", "env:REDIS_URL"
    ])
    error_message = "A secret reference should replace the direct Redis address."
  }
}
