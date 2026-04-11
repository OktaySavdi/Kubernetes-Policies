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
  input.resource.kind == "Ingress"
  count(object.get(input.resource.spec, "tls", [])) == 0
}

result := "fail" {
  input.resource.kind == "Ingress"
  some tls in input.resource.spec.tls
  not tls.secretName
}

evidence := {
  "message": sprintf("Ingress '%v' does not configure TLS or is missing a secretName. All Ingress resources must terminate TLS.", [input.resource.metadata.name]),
  "name": input.resource.metadata.name,
  "namespace": object.get(input.resource.metadata, "namespace", ""),
  "tlsEntries": object.get(input.resource.spec, "tls", []),
} {
  result == "fail"
}
