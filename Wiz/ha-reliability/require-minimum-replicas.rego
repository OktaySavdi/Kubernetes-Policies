# Rule: Require Minimum Replicas
# Category: High Availability
# Severity: Medium
# Description: Deployments and StatefulSets must run at least 2 replicas to ensure
#              availability during node failures and rolling updates.
#              Opt out by setting label: ha-exempt=true on the resource.
# Resources:   Deployment, StatefulSet

package wiz

default result := "pass"

import future.keywords.in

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

default evidence := null

evidence := {
  "message": sprintf("%v '%v' has fewer than 2 replicas. Set spec.replicas >= 2 or add the label ha-exempt=true to opt out.", [input.resource.kind, input.resource.metadata.name]),
  "kind": input.resource.kind,
  "name": input.resource.metadata.name,
  "namespace": object.get(input.resource.metadata, "namespace", ""),
  "replicas": object.get(input.resource.spec, "replicas", 0),
} {
  result == "fail"
}
