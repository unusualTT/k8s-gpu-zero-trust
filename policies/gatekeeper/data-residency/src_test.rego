package k8sdataresidency_test

import rego.v1

import data.k8sdataresidency

params := {"allowedRegions": ["eu-west-*", "eu-central-*", "eu-north-*"]}

affinity(values) := {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": [{"key": "topology.kubernetes.io/region", "operator": "In", "values": values}]}]}}}

pod(labels, spec) := {"kind": "Pod", "metadata": {"name": "p", "labels": labels}, "spec": object.union({"containers": [{"name": "c", "image": "i"}]}, spec)}

pvc(labels) := {"kind": "PersistentVolumeClaim", "metadata": {"name": "data", "labels": labels}, "spec": {}}

violations(obj) := v if {
	v := k8sdataresidency.violation with input as {"review": {"object": obj}, "parameters": params}
}

has_msg(v, fragment) if {
	some x in v
	contains(x.msg, fragment)
}

test_allows_pod_pinned_by_affinity if {
	count(violations(pod({"data-residency": "eu-central-1"}, {"affinity": affinity(["eu-central-1"])}))) == 0
}

test_allows_pod_pinned_by_node_selector if {
	count(violations(pod({"data-residency": "eu-west-1"}, {"nodeSelector": {"topology.kubernetes.io/region": "eu-west-1"}}))) == 0
}

test_allows_eu_pvc if {
	count(violations(pvc({"data-residency": "eu-north-1"}))) == 0
}

test_denies_missing_label_on_pod if {
	v := violations(pod({}, {"affinity": affinity(["eu-central-1"])}))
	count(v) == 1
	has_msg(v, "must carry label \"data-residency\"")
}

test_denies_missing_label_on_pvc if {
	has_msg(violations(pvc({})), "must carry label")
}

test_denies_non_eu_region_label if {
	v := violations(pod({"data-residency": "us-east-1"}, {"nodeSelector": {"topology.kubernetes.io/region": "us-east-1"}}))
	count(v) == 1
	has_msg(v, "not an allowed region")
}

test_denies_non_eu_pvc if {
	has_msg(violations(pvc({"data-residency": "us-west-2"})), "not an allowed region")
}

test_denies_unpinned_pod if {
	has_msg(violations(pod({"data-residency": "eu-central-1"}, {})), "is not pinned")
}

test_denies_affinity_to_other_region if {
	has_msg(violations(pod({"data-residency": "eu-central-1"}, {"affinity": affinity(["eu-central-1", "us-east-1"])})), "is not pinned")
}

test_denies_affinity_term_without_region if {
	aff := {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
		{"matchExpressions": [{"key": "topology.kubernetes.io/region", "operator": "In", "values": ["eu-central-1"]}]},
		{"matchExpressions": [{"key": "nvidia.com/gpu.product", "operator": "Exists"}]},
	]}}}
	has_msg(violations(pod({"data-residency": "eu-central-1"}, {"affinity": aff})), "is not pinned")
}

test_glob_does_not_match_lookalike if {
	has_msg(violations(pvc({"data-residency": "eu-westeros-1"})), "not an allowed region")
}

test_checks_deployment_template if {
	d := {"kind": "Deployment", "metadata": {"name": "d", "labels": {"data-residency": "eu-central-1"}}, "spec": {"template": {
		"metadata": {"labels": {}},
		"spec": {"containers": [], "affinity": affinity(["eu-central-1"])},
	}}}
	has_msg(violations(d), "must carry label")
}

test_checks_statefulset_volume_claim_templates if {
	s := {"kind": "StatefulSet", "metadata": {"name": "s"}, "spec": {
		"template": {"metadata": {"labels": {"data-residency": "eu-central-1"}}, "spec": {"containers": [], "affinity": affinity(["eu-central-1"])}},
		"volumeClaimTemplates": [{"metadata": {"name": "cache", "labels": {"data-residency": "us-east-1"}}}],
	}}
	v := violations(s)
	count(v) == 1
	has_msg(v, "volumeClaimTemplate \"cache\"")
}
