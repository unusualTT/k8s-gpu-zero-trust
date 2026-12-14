package lib.workload_test

import rego.v1

import data.lib.workload

gpu_container := {"name": "c", "image": "x", "resources": {"limits": {"nvidia.com/gpu": 1}}}

test_pod_spec_for_pod if {
	workload.pod_spec({"kind": "Pod", "spec": {"containers": []}}) == {"containers": []}
}

test_pod_spec_for_deployment if {
	workload.pod_spec({"kind": "Deployment", "spec": {"template": {"spec": {"x": 1}}}}) == {"x": 1}
}

test_pod_spec_for_cronjob if {
	obj := {"kind": "CronJob", "spec": {"jobTemplate": {"spec": {"template": {"spec": {"x": 2}}}}}}
	workload.pod_spec(obj) == {"x": 2}
}

test_pod_spec_undefined_for_service if {
	not workload.pod_spec({"kind": "Service", "spec": {}})
}

test_requests_gpu_limit if {
	workload.requests_gpu({"containers": [gpu_container]}, workload.default_gpu_prefixes)
}

test_requests_gpu_init_container if {
	workload.requests_gpu({"containers": [], "initContainers": [gpu_container]}, workload.default_gpu_prefixes)
}

test_requests_gpu_mig_string_quantity if {
	c := {"name": "c", "resources": {"requests": {"nvidia.com/mig-1g.10gb": "2"}}}
	workload.requests_gpu({"containers": [c]}, workload.default_gpu_prefixes)
}

test_zero_gpu_is_not_a_request if {
	c := {"name": "c", "resources": {"limits": {"nvidia.com/gpu": 0}}}
	not workload.requests_gpu({"containers": [c]}, workload.default_gpu_prefixes)
}

test_cpu_only_is_not_a_request if {
	c := {"name": "c", "resources": {"limits": {"cpu": "2"}}}
	not workload.requests_gpu({"containers": [c]}, workload.default_gpu_prefixes)
}

test_node_constrained_by_selector if {
	workload.node_constrained({"nodeSelector": {"k": "a"}}, "k", {"a"})
}

test_node_constrained_by_affinity_all_terms if {
	spec := {"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
		{"matchExpressions": [{"key": "k", "operator": "In", "values": ["a"]}]},
		{"matchExpressions": [{"key": "k", "operator": "In", "values": ["a"]}, {"key": "z", "operator": "Exists"}]},
	]}}}}
	workload.node_constrained(spec, "k", {"a"})
}

test_node_not_constrained_when_one_term_escapes if {
	spec := {"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
		{"matchExpressions": [{"key": "k", "operator": "In", "values": ["a"]}]},
		{"matchExpressions": [{"key": "z", "operator": "Exists"}]},
	]}}}}
	not workload.node_constrained(spec, "k", {"a"})
}

test_node_not_constrained_by_notin if {
	spec := {"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": [{"key": "k", "operator": "NotIn", "values": ["b"]}]}]}}}}
	not workload.node_constrained(spec, "k", {"a"})
}

test_node_not_constrained_by_mixed_values if {
	spec := {"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": [{"key": "k", "operator": "In", "values": ["a", "b"]}]}]}}}}
	not workload.node_constrained(spec, "k", {"a"})
}
