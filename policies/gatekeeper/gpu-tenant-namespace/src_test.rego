package k8sgputenantnamespace_test

import rego.v1

import data.k8sgputenantnamespace

params := {"allowedQuotaClasses": ["small", "medium", "large"]}

inventory := {"cluster": {"v1": {"Namespace": {
	"tenant-a": {"metadata": {"name": "tenant-a", "labels": {"tenant": "tenant-a", "gpu-quota-class": "medium"}}},
	"tenant-x": {"metadata": {"name": "tenant-x", "labels": {"tenant": "tenant-x", "gpu-quota-class": "unlimited"}}},
	"tenant-y": {"metadata": {"name": "tenant-y", "labels": {"tenant": "tenant-y"}}},
	"scratch": {"metadata": {"name": "scratch", "labels": {"team": "research"}}},
}}}}

pod(ns, resources) := {"kind": "Pod", "metadata": {"name": "p", "namespace": ns}, "spec": {"containers": [{"name": "c", "image": "i", "resources": resources}]}}

gpu := {"limits": {"nvidia.com/gpu": 1}}

violations(obj) := v if {
	v := k8sgputenantnamespace.violation with input as {"review": {"object": obj}, "parameters": params}
		with data.inventory as inventory
}

test_allows_gpu_in_tenant_namespace if {
	count(violations(pod("tenant-a", gpu))) == 0
}

test_allows_cpu_pod_anywhere if {
	count(violations(pod("scratch", {"limits": {"cpu": "1"}}))) == 0
}

test_denies_gpu_in_non_tenant_namespace if {
	v := violations(pod("scratch", gpu))
	count(v) == 1
	some x in v
	contains(x.msg, "is not a tenant namespace")
}

test_denies_gpu_with_unapproved_quota_class if {
	v := violations(pod("tenant-x", gpu))
	count(v) == 1
	some x in v
	contains(x.msg, "\"unlimited\"")
}

test_denies_gpu_with_missing_quota_class if {
	v := violations(pod("tenant-y", gpu))
	count(v) == 1
	some x in v
	contains(x.msg, "<unset>")
}

test_denies_gpu_in_unknown_namespace_fail_closed if {
	v := violations(pod("ghost", gpu))
	count(v) == 1
	some x in v
	contains(x.msg, "not known to Gatekeeper")
}

test_denies_mig_slice_in_non_tenant_namespace if {
	count(violations(pod("scratch", {"requests": {"nvidia.com/mig-1g.10gb": 1}}))) > 0
}

test_denies_gpu_deployment_in_non_tenant_namespace if {
	d := {"kind": "Deployment", "metadata": {"name": "d", "namespace": "scratch"}, "spec": {"template": {"spec": {"containers": [{"name": "c", "image": "i", "resources": gpu}]}}}}
	count(violations(d)) == 1
}

test_uses_review_namespace_when_object_has_none if {
	obj := {"kind": "Pod", "metadata": {"generateName": "p-"}, "spec": {"containers": [{"name": "c", "image": "i", "resources": gpu}]}}
	v := k8sgputenantnamespace.violation with input as {"review": {"object": obj, "namespace": "scratch"}, "parameters": params}
		with data.inventory as inventory
	count(v) == 1
}

test_custom_label_names if {
	inv := {"cluster": {"v1": {"Namespace": {"t": {"metadata": {"labels": {"example.com/tenant": "t", "example.com/gpu-class": "small"}}}}}}}
	p := {"allowedQuotaClasses": ["small"], "tenantLabel": "example.com/tenant", "quotaClassLabel": "example.com/gpu-class"}
	v := k8sgputenantnamespace.violation with input as {"review": {"object": pod("t", gpu)}, "parameters": p}
		with data.inventory as inv
	count(v) == 0
}
