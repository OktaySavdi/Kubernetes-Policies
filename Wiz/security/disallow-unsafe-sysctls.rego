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

_system_namespaces := {
  "kube-system", "kube-public", "default", "kube-node-lease",
  "tanzu-package-repo-global", "tanzu-system",
  "vmware-system-auth", "vmware-system-cloud-provider",
  "vmware-system-csi", "vmware-system-tmc",
  "istio-system", "istio-operator",
  "cert-manager", "ingress-nginx", "nginx-ingress",
  "argocd", "flux-system", "external-secrets",
  "monitoring", "tigera-operator", "calico-system",
  "linkerd", "metallb-system", "kubernetes-dashboard",
  "velero", "gatekeeper-system", "wiz", "kube-policy",
}

_in_system_ns {
  _system_namespaces[object.get(input.metadata, "namespace", "")]
}


result := "fail" {
  not _in_system_ns
  some sysctl in object.get(_pod_spec.securityContext, "sysctls", [])
  not sysctl.name in _safe_sysctls
}

_pod_spec := input.spec {
  input.kind == "Pod"
}

_pod_spec := input.spec.template.spec {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_pod_spec := input.spec.jobTemplate.spec.template.spec {
  input.kind == "CronJob"
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' sets unsafe sysctls. Only safe namespaced sysctls are permitted.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "sysctls": object.get(_pod_spec.securityContext, "sysctls", []),
} {
  result == "fail"
}
