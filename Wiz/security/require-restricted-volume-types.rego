# Rule: Require Restricted Volume Types
# Category: Security / Container Hardening
# Severity: Medium
# Description: Only PSS Restricted-compliant volume types are permitted: configMap, csi,
#              downwardAPI, emptyDir, ephemeral, persistentVolumeClaim, projected, secret.
#              Volumes such as hostPath, nfs, iscsi, fc, etc. are disallowed.
# Resources:   Pod, Deployment, DaemonSet, StatefulSet, Job, CronJob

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

_allowed_volume_types := {
  "configMap", "csi", "downwardAPI", "emptyDir",
  "ephemeral", "persistentVolumeClaim", "projected", "secret",
}

result := "fail" {
  not _in_system_ns
  some vol in object.get(_pod_spec, "volumes", [])
  vol_types := {k | vol[k]; k != "name"}
  some vt in vol_types
  not _allowed_volume_types[vt]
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
  "message": sprintf("'%v' uses a volume type not permitted by PSS Restricted policy. Only configMap, csi, downwardAPI, emptyDir, ephemeral, persistentVolumeClaim, projected, and secret are allowed.", [input.metadata.name]),
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
} {
  result == "fail"
}
