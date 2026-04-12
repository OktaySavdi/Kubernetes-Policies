# Rule: Require Ingress TLS
# Category: Governance / Security
# Severity: High
# Description: All Ingress resources must configure TLS termination. Plain HTTP
#              connections expose data in transit and fail compliance requirements.
# Resources:   Ingress

package wiz

import future.keywords.in

default result := "pass"

default evidence := null

result := "fail" {
  input.kind == "Ingress"
  count(object.get(input.spec, "tls", [])) == 0
}

result := "fail" {
  input.kind == "Ingress"
  some tls in input.spec.tls
  not tls.secretName
}

evidence := {
  "message": sprintf("Ingress '%v' does not configure TLS or is missing a secretName. All Ingress resources must terminate TLS.", [input.metadata.name]),
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
  "tlsEntries": object.get(input.spec, "tls", []),
} {
  result == "fail"
}
