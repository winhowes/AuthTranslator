mock_provider "azurerm" {}

variables {
  subscription_id     = "00000000-0000-0000-0000-000000000000"
  resource_group_name = "proxy-rg"
  azure_region        = "eastus"
  dns_name_label      = "proxy-example"
  container_image     = "example.org/authtranslator:test"
}

run "default_container" {
  command = plan
  assert {
    condition     = one(azurerm_container_group.this.exposed_port).port == 8080 && one(azurerm_container_group.this.exposed_port).protocol == "TCP"
    error_message = "The group must expose the container's TCP port."
  }
  assert {
    condition     = one(azurerm_container_group.this.container[0].ports).port == 8080 && azurerm_container_group.this.container[0].image == var.container_image
    error_message = "The service should expose the proxy on TCP port 8080."
  }
  assert {
    condition     = tolist(azurerm_container_group.this.container[0].commands) == tolist(["./authtranslator", "-config", "config.yaml", "-allowlist", "allowlist.yaml", "-denylist", "denylist.yaml", "-enable-metrics=false"])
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
    enable_metrics = true
    redis_ca       = "/etc/certs/ca.pem"
  }
  assert {
    condition = tolist(azurerm_container_group.this.container[0].commands) == tolist([
      "./authtranslator", "-config", var.config_path, "-allowlist", var.allowlist_path, "-denylist", var.denylist_path,
      "-enable-metrics=true", "-redis-addr", var.redis_address, "-redis-ca", var.redis_ca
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
    condition = tolist(azurerm_container_group.this.container[0].commands) == tolist([
      "./authtranslator", "-config", "config.yaml", "-allowlist", "allowlist.yaml", "-denylist", "denylist.yaml",
      "-enable-metrics=false", "-redis-addr-ref", "env:REDIS_URL"
    ])
    error_message = "A secret reference should replace the direct Redis address."
  }
}
