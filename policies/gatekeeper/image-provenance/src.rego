package k8simageprovenance

import rego.v1

import data.lib.workload

# Every container image must come from an allowlisted registry path and be
# pinned by an immutable sha256 digest. Tags alone are mutable and are not
# accepted, even alongside a digest-less reference.

obj := input.review.object

spec := workload.pod_spec(obj)

subject := sprintf("%v %q", [obj.kind, workload.object_name(obj)])

# Registry entries are treated as path prefixes. A trailing "/" is enforced so
# that "registry.example.eu" does not also match "registry.example.eu.evil.io".
normalised_registries := [r |
	some raw in input.parameters.allowedRegistries
	r := ensure_slash(raw)
]

ensure_slash(r) := r if endswith(r, "/")

ensure_slash(r) := concat("", [r, "/"]) if not endswith(r, "/")

from_allowed_registry(image) if {
	some r in normalised_registries
	startswith(image, r)
}

pinned_by_digest(image) if regex.match(`@sha256:[a-f0-9]{64}$`, image)

violation contains {"msg": msg} if {
	some c in workload.containers(spec)
	not from_allowed_registry(c.image)
	msg := sprintf("%v: container %q image %q is not from an allowed registry %v", [subject, c.name, c.image, normalised_registries])
}

violation contains {"msg": msg} if {
	some c in workload.containers(spec)
	not pinned_by_digest(c.image)
	msg := sprintf("%v: container %q image %q must be pinned by sha256 digest", [subject, c.name, c.image])
}
