# Rule: Disallow NodePort Services
# Category: Security / Network
# Severity: High
# Description: NodePort services bind directly to node IPs on high-numbered ports,
#              bypassing Ingress controllers and WAF. All external traffic must flow
#              through Ingress/LoadBalancer with proper TLS and WAF inspection.
# Resources:   Service

package wiz

default result := "pass"

result := "fail" {
  input.resource.kind == "Service"
  input.resource.spec.type == "NodePort"
}

result := "fail" {
  input.resource.kind == "Service"
  some port in object.get(input.resource.spec, "ports", [])
  port.nodePort > 0
}
