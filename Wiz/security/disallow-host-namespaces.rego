# Rule: Disallow Host Namespaces
# Category: Security / Isolation
# Severity: Critical
# Description: Sharing the host network, PID, or IPC namespace breaks container
#              isolation and allows processes to see/affect other containers on the node.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

result := "fail" {
  _pod_spec.hostNetwork == true
}

result := "fail" {
  _pod_spec.hostPID == true
}

result := "fail" {
  _pod_spec.hostIPC == true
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
