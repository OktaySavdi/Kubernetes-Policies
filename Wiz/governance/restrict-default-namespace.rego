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
  input.resource.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Service"}
  input.resource.metadata.namespace == "default"
}

evidence := {
  "message": sprintf("%v '%v' is deployed in the 'default' namespace. Move it to a governed namespace.", [input.resource.kind, input.resource.metadata.name]),
  "kind": input.resource.kind,
  "name": input.resource.metadata.name,
  "namespace": input.resource.metadata.namespace,
} {
  result == "fail"
}
