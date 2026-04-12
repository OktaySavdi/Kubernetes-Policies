# Rule: Disallow Host Path Volumes
# Category: Security / Host Access
# Severity: Critical
# Description: hostPath volumes mount directories from the node filesystem directly into
#              the container, allowing read/write access to sensitive host paths and enabling
#              container escape or node compromise.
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
  some volume in object.get(_pod_spec, "volumes", [])
  volume.hostPath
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
  "message": sprintf("%v '%v' mounts a hostPath volume. Remove hostPath volumes and use PersistentVolumeClaims instead.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "volumes": object.get(_pod_spec, "volumes", []),
} {
  result == "fail"
}
