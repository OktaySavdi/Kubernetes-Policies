# Rule: PDB maxUnavailable Must Be Non-Zero
# Category: High Availability
# Severity: High
# Description: A PodDisruptionBudget with maxUnavailable=0 (or minAvailable equal to
#              the total replica count) blocks node drains completely, making cluster
#              maintenance impossible. maxUnavailable must be >= 1.
# Resources:   PodDisruptionBudget

package wiz

default result := "pass"

import future.keywords.in

result := "fail" {
  input.resource.kind == "PodDisruptionBudget"
  input.resource.spec.maxUnavailable == 0
}

result := "fail" {
  input.resource.kind == "PodDisruptionBudget"
  input.resource.spec.maxUnavailable == "0%"
}

result := "fail" {
  input.resource.kind == "PodDisruptionBudget"
  not input.resource.spec.maxUnavailable
  not input.resource.spec.minAvailable
}

default evidence := null

evidence := {
  "message": sprintf("PodDisruptionBudget '%v' has maxUnavailable=0 or is missing maxUnavailable. This blocks node drains. Set maxUnavailable >= 1.", [input.resource.metadata.name]),
  "name": input.resource.metadata.name,
  "namespace": object.get(input.resource.metadata, "namespace", ""),
  "maxUnavailable": object.get(input.resource.spec, "maxUnavailable", "not set"),
  "minAvailable": object.get(input.resource.spec, "minAvailable", "not set"),
} {
  result == "fail"
}
