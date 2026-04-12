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
  input.kind in {"Deployment", "StatefulSet"}
  object.get(input.metadata.labels, "ha-exempt", "false") != "true"
  input.spec.replicas < 2
}

result := "fail" {
  input.kind in {"Deployment", "StatefulSet"}
  object.get(input.metadata.labels, "ha-exempt", "false") != "true"
  not input.spec.replicas
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' has fewer than 2 replicas. Set spec.replicas >= 2 or add the label ha-exempt=true to opt out.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
  "replicas": object.get(input.spec, "replicas", 0),
} {
  result == "fail"
}
