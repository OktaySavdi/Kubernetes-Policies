# Rule: Require Resource Requests and Limits
# Category: High Availability / Reliability
# Severity: High
# Description: Every container must declare CPU and memory requests (for scheduling)
#              and a memory limit (to prevent OOMKilled cascades). CPU limits are
#              intentionally NOT required to avoid CPU throttling.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

import future.keywords.in

result := "fail" {
  some container in _all_containers
  _missing_requests_or_limits(container)
}

_missing_requests_or_limits(container) {
  not object.get(container, "resources", {}).requests.cpu
}

_missing_requests_or_limits(container) {
  not object.get(container, "resources", {}).requests.memory
}

_missing_requests_or_limits(container) {
  not object.get(container, "resources", {}).limits.memory
}

_all_containers := array.concat(
  object.get(input.resource.spec.template.spec, "containers", []),
  object.get(input.resource.spec.template.spec, "initContainers", [])
) {
  input.resource.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_all_containers := array.concat(
  object.get(input.resource.spec, "containers", []),
  object.get(input.resource.spec, "initContainers", [])
) {
  input.resource.kind == "Pod"
}

_all_containers := array.concat(
  object.get(input.resource.spec.jobTemplate.spec.template.spec, "containers", []),
  object.get(input.resource.spec.jobTemplate.spec.template.spec, "initContainers", [])
) {
  input.resource.kind == "CronJob"
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' has containers missing CPU/memory requests or a memory limit. Define resources.requests.cpu, resources.requests.memory, and resources.limits.memory for every container.", [input.resource.kind, input.resource.metadata.name]),
  "kind": input.resource.kind,
  "name": input.resource.metadata.name,
  "namespace": object.get(input.resource.metadata, "namespace", ""),
} {
  result == "fail"
}
