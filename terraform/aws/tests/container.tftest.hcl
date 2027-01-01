mock_provider "aws" {}

variables {
  aws_region         = "us-east-1"
  execution_role_arn = "arn:aws:iam::123456789012:role/ecsTaskExecutionRole"
  subnet_ids         = ["subnet-0123456789abcdef0"]
  security_group_id  = "sg-0123456789abcdef0"
  container_image    = "example.org/authtranslator:test"
}

run "default_container" {
  command = plan
  assert {
    condition     = jsondecode(aws_ecs_task_definition.this.container_definitions)[0].portMappings[0].containerPort == 8080 && jsondecode(aws_ecs_task_definition.this.container_definitions)[0].image == var.container_image
    error_message = "The service should expose the proxy on TCP port 8080."
  }
  assert {
    condition     = tolist(jsondecode(aws_ecs_task_definition.this.container_definitions)[0].command) == tolist(["-config", "config.yaml", "-allowlist", "allowlist.yaml", "-denylist", "denylist.yaml"])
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
    condition = tolist(jsondecode(aws_ecs_task_definition.this.container_definitions)[0].command) == tolist([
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
    condition = tolist(jsondecode(aws_ecs_task_definition.this.container_definitions)[0].command) == tolist([
      "-config", "config.yaml", "-allowlist", "allowlist.yaml", "-denylist", "denylist.yaml",
      "-redis-addr-ref", "env:REDIS_URL"
    ])
    error_message = "A secret reference should replace the direct Redis address."
  }
}
