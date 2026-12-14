package k8sconfidentialcomputing_test

import rego.v1

import data.k8sconfidentialcomputing

params := {
	"allowedRuntimeClasses": ["kata-cc", "nvidia-cc"],
	"nodeLabels": [
		{"key": "feature.node.kubernetes.io/cpu-security.sev.snp.enabled", "values": ["true"]},
		{"key": "nvidia.com/cc.ready.state", "values": ["true"]},
	],
}

cc_nodes := {
	"feature.node.kubernetes.io/cpu-security.sev.snp.enabled": "true",
	"nvidia.com/cc.ready.state": "true",
}

pod(labels, spec) := {"kind": "Pod", "metadata": {"name": "p", "labels": labels}, "spec": object.union({"containers": [{"name": "c", "image": "i"}]}, spec)}

violations(obj) := v if {
	v := k8sconfidentialcomputing.violation with input as {"review": {"object": obj}, "parameters": params}
}

has_msg(v, fragment) if {
	some x in v
	contains(x.msg, fragment)
}

test_allows_confidential_pod_on_cc_nodes if {
	count(violations(pod({"confidential": "required"}, {"runtimeClassName": "nvidia-cc", "nodeSelector": cc_nodes}))) == 0
}

test_allows_cc_nodes_via_affinity if {
	aff := {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": [
		{"key": "feature.node.kubernetes.io/cpu-security.sev.snp.enabled", "operator": "In", "values": ["true"]},
		{"key": "nvidia.com/cc.ready.state", "operator": "In", "values": ["true"]},
	]}]}}}
	count(violations(pod({"confidential": "required"}, {"runtimeClassName": "kata-cc", "affinity": aff}))) == 0
}

test_ignores_workloads_without_label if {
	count(violations(pod({}, {}))) == 0
	count(violations(pod({"confidential": "optional"}, {}))) == 0
}

test_denies_missing_runtime_class if {
	v := violations(pod({"confidential": "required"}, {"nodeSelector": cc_nodes}))
	count(v) == 1
	has_msg(v, "runtimeClassName \"<unset>\"")
}

test_denies_non_cc_runtime_class if {
	has_msg(violations(pod({"confidential": "required"}, {"runtimeClassName": "nvidia", "nodeSelector": cc_nodes})), "runtimeClassName \"nvidia\"")
}

test_denies_missing_cc_node_pinning if {
	v := violations(pod({"confidential": "required"}, {"runtimeClassName": "nvidia-cc"}))
	count(v) == 2
}

test_denies_partial_node_pinning if {
	sel := {"feature.node.kubernetes.io/cpu-security.sev.snp.enabled": "true"}
	v := violations(pod({"confidential": "required"}, {"runtimeClassName": "nvidia-cc", "nodeSelector": sel}))
	count(v) == 1
	has_msg(v, "nvidia.com/cc.ready.state")
}

test_checks_job_template if {
	j := {"kind": "Job", "metadata": {"name": "j"}, "spec": {"template": {"metadata": {"labels": {"confidential": "required"}}, "spec": {"containers": []}}}}
	count(violations(j)) == 3
}
