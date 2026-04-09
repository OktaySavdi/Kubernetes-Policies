# Rule: Restrict Default Namespace
# Category: Governance / Namespace Hygiene
# Severity: Medium
# Description: The default namespace has no quotas, network policy, or ownership.
#              All workloads must be deployed in named, governed namespaces.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob, Service

package wiz

import future.keywords.in

default result := "pass"

result := "fail" {
  input.resource.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Service"}
  input.resource.metadata.namespace == "default"
}
