# Rule: Disallow Secrets from Environment Variables
# Category: Security / Secrets Management
# Severity: High
# Description: Secrets referenced via env[].valueFrom.secretKeyRef or envFrom[].secretRef
#              are visible in pod specs, process listings, and logs. Mount secrets as
#              volumes with projected volumes or use an external secrets manager instead.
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
  some container in _all_containers
  some env in object.get(container, "env", [])
  env.valueFrom.secretKeyRef
}

result := "fail" {
  not _in_system_ns
  some container in _all_containers
  object.get(container, "envFrom", []) != []
  some envFrom in container.envFrom
  envFrom.secretRef
}

_all_containers := array.concat(
  object.get(input.spec.template.spec, "containers", []),
  object.get(input.spec.template.spec, "initContainers", [])
) {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_all_containers := array.concat(
  object.get(input.spec, "containers", []),
  object.get(input.spec, "initContainers", [])
) {
  input.kind == "Pod"
}

_all_containers := array.concat(
  object.get(input.spec.jobTemplate.spec.template.spec, "containers", []),
  object.get(input.spec.jobTemplate.spec.template.spec, "initContainers", [])
) {
  input.kind == "CronJob"
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' injects Kubernetes Secrets via environment variables. Mount secrets as files or use an external secrets manager.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
} {
  result == "fail"
}
