# Rule: PDB maxUnavailable Must Be Non-Zero
# Category: High Availability
# Severity: High
# Description: A PodDisruptionBudget with maxUnavailable=0 (or minAvailable equal to
#              the total replica count) blocks node drains completely, making cluster
#              maintenance impossible. maxUnavailable must be >= 1.
# Resources:   PodDisruptionBudget

package wiz

default result := "pass"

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
