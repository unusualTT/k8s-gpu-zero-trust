package k8sgpupodsecurity

import rego.v1

import data.lib.workload

# Hardened runtime profile for any Pod (or Pod template) that requests a GPU.
# GPU workloads are attractive escape targets: they ship large native
# libraries and talk to a kernel driver, so they get the strictest profile.

allowed_seccomp := object.get(input.parameters, "allowedSeccompProfiles", ["RuntimeDefault"])

obj := input.review.object

spec := workload.pod_spec(obj)

gpu_workload if workload.requests_gpu(spec, workload.gpu_prefixes(input.parameters))

subject := sprintf("%v %q", [obj.kind, workload.object_name(obj)])

# effective returns the container-level securityContext value if set,
# otherwise the pod-level value.
effective(c, key) := v if {
	v := c.securityContext[key]
} else := v if {
	v := spec.securityContext[key]
}

violation contains {"msg": msg} if {
	gpu_workload
	some field in ["hostNetwork", "hostPID", "hostIPC"]
	spec[field] == true
	msg := sprintf("%v requests GPUs and must not set %v", [subject, field])
}

violation contains {"msg": msg} if {
	gpu_workload
	some vol in object.get(spec, "volumes", [])
	vol.hostPath
	msg := sprintf("%v requests GPUs and must not mount hostPath volume %q", [subject, vol.name])
}

violation contains {"msg": msg} if {
	gpu_workload
	some c in workload.containers(spec)
	c.securityContext.privileged == true
	msg := sprintf("%v: container %q must not be privileged", [subject, c.name])
}

violation contains {"msg": msg} if {
	gpu_workload
	some c in workload.containers(spec)
	not c.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("%v: container %q must set allowPrivilegeEscalation: false", [subject, c.name])
}

violation contains {"msg": msg} if {
	gpu_workload
	some c in workload.containers(spec)
	not runs_as_non_root(c)
	msg := sprintf("%v: container %q must set runAsNonRoot: true", [subject, c.name])
}

violation contains {"msg": msg} if {
	gpu_workload
	some c in workload.containers(spec)
	effective(c, "runAsUser") == 0
	msg := sprintf("%v: container %q must not run as UID 0", [subject, c.name])
}

violation contains {"msg": msg} if {
	gpu_workload
	some c in workload.containers(spec)
	not c.securityContext.readOnlyRootFilesystem == true
	msg := sprintf("%v: container %q must set readOnlyRootFilesystem: true", [subject, c.name])
}

violation contains {"msg": msg} if {
	gpu_workload
	some c in workload.containers(spec)
	not drops_all(c)
	msg := sprintf("%v: container %q must drop ALL capabilities", [subject, c.name])
}

violation contains {"msg": msg} if {
	gpu_workload
	some c in workload.containers(spec)
	count(object.get(c, ["securityContext", "capabilities", "add"], [])) > 0
	msg := sprintf("%v: container %q must not add capabilities", [subject, c.name])
}

violation contains {"msg": msg} if {
	gpu_workload
	some c in workload.containers(spec)
	profile := object.get(effective(c, "seccompProfile"), "type", "<unset>")
	not profile in allowed_seccomp
	msg := sprintf("%v: container %q seccomp profile %q is not in %v", [subject, c.name, profile, allowed_seccomp])
}

violation contains {"msg": msg} if {
	gpu_workload
	some c in workload.containers(spec)
	not effective(c, "seccompProfile")
	msg := sprintf("%v: container %q must set a seccomp profile (one of %v)", [subject, c.name, allowed_seccomp])
}

runs_as_non_root(c) if effective(c, "runAsNonRoot") == true

drops_all(c) if {
	some cap in c.securityContext.capabilities.drop
	upper(cap) == "ALL"
}
