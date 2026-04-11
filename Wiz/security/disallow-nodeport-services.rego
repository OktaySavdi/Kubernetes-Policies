# Rule: Disallow NodePort Services
# Category: Security / Network
# Severity: High
# Description: NodePort services bind directly to node IPs on high-numbered ports,
#              bypassing Ingress controllers and WAF. All external traffic must flow
#              through Ingress/LoadBalancer with proper TLS and WAF inspection.
# Resources:   Service

package wiz

default result := "pass"

import future.keywords.in

result := "fail" {
  input.resource.kind == "Service"
  input.resource.spec.type == "NodePort"
}

result := "fail" {
  input.resource.kind == "Service"
  some port in object.get(input.resource.spec, "ports", [])
  port.nodePort > 0
}

default evidence := null

evidence := {
  "message": sprintf("Service '%v' uses NodePort type or a nodePort binding. Use ClusterIP with Ingress for external access.", [input.resource.metadata.name]),
  "name": input.resource.metadata.name,
  "namespace": object.get(input.resource.metadata, "namespace", ""),
  "type": object.get(input.resource.spec, "type", "ClusterIP"),
} {
  result == "fail"
}
