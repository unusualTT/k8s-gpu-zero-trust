package k8sgpupodsecurity_test

import rego.v1

import data.k8sgpupodsecurity

hardened_sc := {
	"allowPrivilegeEscalation": false,
	"readOnlyRootFilesystem": true,
	"capabilities": {"drop": ["ALL"]},
}

pod_sc := {
	"runAsNonRoot": true,
	"runAsUser": 10001,
	"seccompProfile": {"type": "RuntimeDefault"},
}

container(sc) := {"name": "server", "image": "i", "resources": {"limits": {"nvidia.com/gpu": 1}}, "securityContext": sc}

pod(spec) := {"kind": "Pod", "metadata": {"name": "p", "namespace": "tenant-a"}, "spec": spec}

good_spec := {"securityContext": pod_sc, "containers": [container(hardened_sc)]}

violations(spec) := v if {
	v := k8sgpupodsecurity.violation with input as {"review": {"object": pod(spec)}, "parameters": {}}
}

has_msg(v, fragment) if {
	some x in v
	contains(x.msg, fragment)
}

test_allows_hardened_gpu_pod if {
	count(violations(good_spec)) == 0
}

test_allows_container_level_seccomp_and_nonroot if {
	sc := object.union(hardened_sc, {"runAsNonRoot": true, "seccompProfile": {"type": "RuntimeDefault"}})
	count(violations({"containers": [container(sc)]})) == 0
}

test_ignores_non_gpu_pods if {
	spec := {"containers": [{"name": "c", "image": "i", "securityContext": {"privileged": true}}]}
	count(violations(spec)) == 0
}

test_denies_privileged if {
	spec := object.union(good_spec, {"containers": [container(object.union(hardened_sc, {"privileged": true}))]})
	has_msg(violations(spec), "must not be privileged")
}

test_denies_privilege_escalation_unset if {
	sc := object.remove(hardened_sc, ["allowPrivilegeEscalation"])
	has_msg(violations(object.union(good_spec, {"containers": [container(sc)]})), "allowPrivilegeEscalation")
}

test_denies_root_user if {
	spec := object.union(good_spec, {"securityContext": object.union(pod_sc, {"runAsUser": 0})})
	has_msg(violations(spec), "UID 0")
}

test_denies_missing_run_as_non_root if {
	spec := {"securityContext": object.remove(pod_sc, ["runAsNonRoot"]), "containers": good_spec.containers}
	has_msg(violations(spec), "runAsNonRoot")
}

test_container_overrides_pod_run_as_non_root if {
	sc := object.union(hardened_sc, {"runAsNonRoot": false})
	has_msg(violations(object.union(good_spec, {"containers": [container(sc)]})), "runAsNonRoot")
}

test_denies_writable_root_fs if {
	sc := object.union(hardened_sc, {"readOnlyRootFilesystem": false})
	has_msg(violations(object.union(good_spec, {"containers": [container(sc)]})), "readOnlyRootFilesystem")
}

test_denies_missing_drop_all if {
	sc := object.union(hardened_sc, {"capabilities": {"drop": ["NET_RAW"]}})
	has_msg(violations(object.union(good_spec, {"containers": [container(sc)]})), "drop ALL")
}

test_denies_added_capabilities if {
	sc := object.union(hardened_sc, {"capabilities": {"drop": ["ALL"], "add": ["SYS_ADMIN"]}})
	has_msg(violations(object.union(good_spec, {"containers": [container(sc)]})), "must not add capabilities")
}

test_denies_unconfined_seccomp if {
	spec := object.union(good_spec, {"securityContext": object.union(pod_sc, {"seccompProfile": {"type": "Unconfined"}})})
	has_msg(violations(spec), "\"Unconfined\"")
}

test_denies_missing_seccomp if {
	spec := {"securityContext": object.remove(pod_sc, ["seccompProfile"]), "containers": good_spec.containers}
	has_msg(violations(spec), "must set a seccomp profile")
}

test_denies_host_namespaces if {
	v := violations(object.union(good_spec, {"hostNetwork": true, "hostPID": true, "hostIPC": true}))
	has_msg(v, "hostNetwork")
	has_msg(v, "hostPID")
	has_msg(v, "hostIPC")
}

test_denies_host_path if {
	spec := object.union(good_spec, {"volumes": [{"name": "drivers", "hostPath": {"path": "/usr/lib"}}]})
	has_msg(violations(spec), "hostPath volume \"drivers\"")
}

test_checks_init_containers if {
	init := {"name": "fetch", "image": "i", "securityContext": {"privileged": true}}
	spec := object.union(good_spec, {"initContainers": [init]})
	has_msg(violations(spec), "container \"fetch\" must not be privileged")
}

test_checks_deployment_template if {
	d := {"kind": "Deployment", "metadata": {"name": "d"}, "spec": {"template": {"spec": object.union(good_spec, {"hostNetwork": true})}}}
	v := k8sgpupodsecurity.violation with input as {"review": {"object": d}, "parameters": {}}
	has_msg(v, "hostNetwork")
}

test_localhost_profile_allowed_by_parameter if {
	spec := object.union(good_spec, {"securityContext": object.union(pod_sc, {"seccompProfile": {"type": "Localhost", "localhostProfile": "gpu.json"}})})
	v := k8sgpupodsecurity.violation with input as {"review": {"object": pod(spec)}, "parameters": {"allowedSeccompProfiles": ["RuntimeDefault", "Localhost"]}}
	count(v) == 0
}
