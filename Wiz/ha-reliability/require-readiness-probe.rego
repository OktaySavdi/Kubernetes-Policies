# Rule: Require Readiness Probe
# Category: High Availability / Reliability
# Severity: Medium
# Description: All containers must define a readinessProbe so Kubernetes can remove
#              unready pods from Service load balancers during startup or transient failures.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet

package wiz

default result := "pass"

import future.keywords.in

result := "fail" {
  some container in _containers
  not container.readinessProbe
}

_containers := input.resource.spec.containers {
  input.resource.kind == "Pod"
}

_containers := input.resource.spec.template.spec.containers {
  input.resource.kind in {"Deployment", "StatefulSet", "DaemonSet"}
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' has containers without a readinessProbe. All containers must define a readiness probe so unready pods are removed from load balancers.", [input.resource.kind, input.resource.metadata.name]),
  "kind": input.resource.kind,
  "name": input.resource.metadata.name,
  "namespace": object.get(input.resource.metadata, "namespace", ""),
} {
  result == "fail"
}
