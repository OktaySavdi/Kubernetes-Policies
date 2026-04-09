# Rule: Require Minimum Replicas
# Category: High Availability
# Severity: Medium
# Description: Deployments and StatefulSets must run at least 2 replicas to ensure
#              availability during node failures and rolling updates.
#              Opt out by setting label: ha-exempt=true on the resource.
# Resources:   Deployment, StatefulSet

package wiz

default result := "pass"

result := "fail" {
  input.resource.kind in {"Deployment", "StatefulSet"}
  object.get(input.resource.metadata.labels, "ha-exempt", "false") != "true"
  input.resource.spec.replicas < 2
}

result := "fail" {
  input.resource.kind in {"Deployment", "StatefulSet"}
  object.get(input.resource.metadata.labels, "ha-exempt", "false") != "true"
  not input.resource.spec.replicas
}
