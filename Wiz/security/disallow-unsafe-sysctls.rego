# Rule: Disallow Unsafe Sysctls
# Category: Security / Kernel
# Severity: High
# Description: Unsafe sysctls modify kernel parameters and can break node stability
#              or allow container escape. Only safe namespaced sysctls are permitted.
# Allowed safe sysctls: kernel.shm_rmid_forced, net.ipv4.ip_local_port_range,
#                       net.ipv4.tcp_syncookies, net.ipv4.ping_group_range,
#                       net.ipv4.ip_unprivileged_port_start, net.ipv4.ip_local_reserved_ports
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

import future.keywords.in

import future.keywords.in

default result := "pass"

_safe_sysctls := {
  "kernel.shm_rmid_forced",
  "net.ipv4.ip_local_port_range",
  "net.ipv4.tcp_syncookies",
  "net.ipv4.ping_group_range",
  "net.ipv4.ip_unprivileged_port_start",
  "net.ipv4.ip_local_reserved_ports",
}

result := "fail" {
  some sysctl in object.get(_pod_spec.securityContext, "sysctls", [])
  not sysctl.name in _safe_sysctls
}

_pod_spec := input.resource.spec {
  input.resource.kind == "Pod"
}

_pod_spec := input.resource.spec.template.spec {
  input.resource.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_pod_spec := input.resource.spec.jobTemplate.spec.template.spec {
  input.resource.kind == "CronJob"
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' sets unsafe sysctls. Only safe namespaced sysctls are permitted.", [input.resource.kind, input.resource.metadata.name]),
  "kind": input.resource.kind,
  "name": input.resource.metadata.name,
  "sysctls": object.get(_pod_spec.securityContext, "sysctls", []),
} {
  result == "fail"
}
