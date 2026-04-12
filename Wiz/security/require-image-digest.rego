# Rule: Require Image Digest References
# Category: Supply Chain Security
# Severity: Medium
# Description: Container images should use digest references (image@sha256:...) instead
#              of mutable tags to ensure immutability and reproducibility of deployments.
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

result := "fail" {
  not _in_system_ns
  some container in _all_containers
  not contains(container.image, "@")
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

_all_containers := array.concat(
  array.concat(
    object.get(_pod_spec, "containers", []),
    object.get(_pod_spec, "initContainers", [])
  ),
  object.get(_pod_spec, "ephemeralContainers", [])
)

default evidence := null

evidence := {
  "message": sprintf("'%v' has containers using mutable image tags without a digest reference. Use image@sha256:<digest> for immutability.", [input.metadata.name]),
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
} {
  result == "fail"
}
