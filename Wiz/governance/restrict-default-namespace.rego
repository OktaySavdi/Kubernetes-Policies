# Rule: Restrict Default Namespace
# Category: Governance / Namespace Hygiene
# Severity: Medium
# Description: The default namespace has no quotas, network policy, or ownership.
#              All workloads must be deployed in named, governed namespaces.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob, Service

package wiz

import future.keywords.in

default result := "pass"

default evidence := null

result := "fail" {
  input.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Service"}
  input.metadata.namespace == "default"
}

evidence := {
  "message": sprintf("%v '%v' is deployed in the 'default' namespace. Move it to a governed namespace.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "namespace": input.metadata.namespace,
} {
  result == "fail"
}
