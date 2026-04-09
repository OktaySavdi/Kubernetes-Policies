# Rule: Disallow shareProcessNamespace
# Category: Security / Isolation
# Severity: High
# Description: Enabling shareProcessNamespace allows all containers in a Pod to see
#              each other's processes, enabling potential credential theft or signal injection.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

result := "fail" {
  _pod_spec.shareProcessNamespace == true
}

_pod_spec := input.resource.spec {
  input.resource.kind == "Pod"
}

_pod_spec := input.resource.spec.template.spec {
  input.resource.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_pod_spec := input.resource.spec.jobTemplate.spec.template.spec {
  input.resource.kind == "CronJob"
}
