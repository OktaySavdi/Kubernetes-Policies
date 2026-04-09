# Rule: Require Readiness Probe
# Category: High Availability / Reliability
# Severity: Medium
# Description: All containers must define a readinessProbe so Kubernetes can remove
#              unready pods from Service load balancers during startup or transient failures.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet

package wiz

default result := "pass"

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
