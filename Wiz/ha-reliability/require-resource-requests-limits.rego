# Rule: Require Resource Requests and Limits
# Category: High Availability / Reliability
# Severity: High
# Description: Every container must declare CPU and memory requests (for scheduling)
#              and a memory limit (to prevent OOMKilled cascades). CPU limits are
#              intentionally NOT required to avoid CPU throttling.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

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
