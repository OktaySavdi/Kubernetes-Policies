# Rule: Disallow Host Namespaces
# Category: Security / Isolation
# Severity: Critical
# Description: Sharing the host network, PID, or IPC namespace breaks container
#              isolation and allows processes to see/affect other containers on the node.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

import future.keywords.in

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
  _pod_spec.hostNetwork == true
}

result := "fail" {
  not _in_system_ns
  _pod_spec.hostPID == true
}

result := "fail" {
  not _in_system_ns
  _pod_spec.hostIPC == true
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
  "message": sprintf("%v '%v' enables host namespace sharing (hostNetwork, hostPID, or hostIPC). Remove all host namespace flags.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "hostNetwork": object.get(_pod_spec, "hostNetwork", false),
  "hostPID": object.get(_pod_spec, "hostPID", false),
  "hostIPC": object.get(_pod_spec, "hostIPC", false),
} {
  result == "fail"
}
