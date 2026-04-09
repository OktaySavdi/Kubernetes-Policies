# Rule: Disallow Host Ports
# Category: Security / Network
# Severity: High
# Description: Binding container ports to host node ports exposes services directly
#              on the node IP, bypassing Ingress and WAF controls.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

result := "fail" {
  some container in _all_containers
  some port in object.get(container, "ports", [])
  port.hostPort > 0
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
