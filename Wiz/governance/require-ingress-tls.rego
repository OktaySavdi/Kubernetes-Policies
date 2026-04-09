# Rule: Require Ingress TLS
# Category: Governance / Security
# Severity: High
# Description: All Ingress resources must configure TLS termination. Plain HTTP
#              connections expose data in transit and fail compliance requirements.
# Resources:   Ingress

package wiz

default result := "pass"

result := "fail" {
  input.resource.kind == "Ingress"
  count(object.get(input.resource.spec, "tls", [])) == 0
}

result := "fail" {
  input.resource.kind == "Ingress"
  some tls in input.resource.spec.tls
  not tls.secretName
}
