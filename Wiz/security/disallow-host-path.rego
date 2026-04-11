# Rule: Disallow Host Path Volumes
# Category: Security / Host Access
# Severity: Critical
# Description: hostPath volumes mount directories from the node filesystem directly into
#              the container, allowing read/write access to sensitive host paths and enabling
#              container escape or node compromise.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

import future.keywords.in

result := "fail" {
  some volume in object.get(_pod_spec, "volumes", [])
  volume.hostPath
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

default evidence := null

evidence := {
  "message": sprintf("%v '%v' mounts a hostPath volume. Remove hostPath volumes and use PersistentVolumeClaims instead.", [input.resource.kind, input.resource.metadata.name]),
  "kind": input.resource.kind,
  "name": input.resource.metadata.name,
  "volumes": object.get(_pod_spec, "volumes", []),
} {
  result == "fail"
}
