# Rule: Disallow Host Ports
# Category: Security / Network
# Severity: High
# Description: Binding container ports to host node ports exposes services directly
#              on the node IP, bypassing Ingress and WAF controls.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

import future.keywords.in

result := "fail" {
  some container in _all_containers
  some port in object.get(container, "ports", [])
  port.hostPort > 0
}

_all_containers := array.concat(
  object.get(input.spec.template.spec, "containers", []),
  object.get(input.spec.template.spec, "initContainers", [])
) {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_all_containers := array.concat(
  object.get(input.spec, "containers", []),
  object.get(input.spec, "initContainers", [])
) {
  input.kind == "Pod"
}

_all_containers := array.concat(
  object.get(input.spec.jobTemplate.spec.template.spec, "containers", []),
  object.get(input.spec.jobTemplate.spec.template.spec, "initContainers", [])
) {
  input.kind == "CronJob"
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' binds a container port directly to a host node port. Remove all hostPort bindings.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
} {
  result == "fail"
}
