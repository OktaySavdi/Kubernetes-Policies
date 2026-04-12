# Rule: Disallow shareProcessNamespace
# Category: Security / Isolation
# Severity: High
# Description: Enabling shareProcessNamespace allows all containers in a Pod to see
#              each other's processes, enabling potential credential theft or signal injection.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

import future.keywords.in

result := "fail" {
  _pod_spec.shareProcessNamespace == true
}

_pod_spec := input.spec {
  input.kind == "Pod"
}

_pod_spec := input.spec.template.spec {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_pod_spec := input.spec.jobTemplate.spec.template.spec {
  input.kind == "CronJob"
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' has shareProcessNamespace enabled. Disable it to prevent cross-container process visibility.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
} {
  result == "fail"
}
