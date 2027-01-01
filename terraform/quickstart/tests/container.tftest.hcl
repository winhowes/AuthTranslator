mock_provider "docker" {}

run "default_container" {
  command = plan
  assert {
    condition     = docker_container.authtranslator.ports[0].ip == "127.0.0.1" && docker_container.authtranslator.ports[0].external == 8080 && docker_container.authtranslator.ports[0].internal == 8080
    error_message = "The quickstart should listen on loopback by default."
  }
  assert {
    condition     = one(docker_container.authtranslator.volumes).container_path == "/conf" && one(docker_container.authtranslator.volumes).read_only
    error_message = "Mount the configuration directory read-only."
  }
  assert {
    condition = alltrue([
      for name in ["config", "allowlist", "denylist"] :
      fileexists("${one(docker_container.authtranslator.volumes).host_path}/${name}.yaml") && contains(docker_container.authtranslator.command, "-${name}=/conf/${name}.yaml")
    ])
    error_message = "Each flag must refer to a file shipped in the quickstart."
  }
}

run "custom_container" {
  command = plan
  variables {
    config_dir = "/opt/settings"
    bind_ip    = "0.0.0.0"
  }
  assert {
    condition     = docker_container.authtranslator.ports[0].ip == var.bind_ip && one(docker_container.authtranslator.volumes).host_path == var.config_dir
    error_message = "Honor custom host paths and port bindings."
  }
}

run "self_configured_image" {
  command = plan
  variables {
    config_dir = ""
  }
  assert {
    condition     = length(docker_container.authtranslator.volumes) == 0
    error_message = "Self-configured images should be usable without mounted files."
  }
}
