# k8s-gpu-zero-trust

Zero-trust admission and network policy for **multi-tenant GPU inference on Kubernetes**, aimed at EU data-residency requirements. It uses OPA Gatekeeper and Cilium.

| Policy | Enforces |
|---|---|
| `gpu-pod-security` | Pods that request GPUs run as non-root, unprivileged, with a read-only root filesystem, all capabilities dropped and a RuntimeDefault seccomp profile |
| `image-provenance` | Images come only from approved registries and are pinned by `sha256` digest |
| `data-residency` | Workloads and PVCs carry an EU region label and are scheduled only onto nodes in that region |
| `confidential-computing` | Workloads that opt in use a confidential RuntimeClass and run on SEV-SNP and GPU-CC nodes |
| `gpu-tenant-namespace` | GPUs can be requested only in namespaces labelled as GPU tenants (checked against the Gatekeeper inventory) |
| `tenant-labels` | Every object has tenant, cost-center and data-classification labels and an owner annotation, and its tenant label matches the namespace's |
| `network/` (Cilium) | Default deny. Only the inference gateway can reach the model server, and only with mutual authentication (mTLS). Egress is limited to DNS and the internal registry |

Rego source lives in `policies/gatekeeper/<policy>/src.rego` and is unit-tested. `scripts/render_templates.py` embeds it, together with the shared `lib/`, into the ConstraintTemplates, so the deployed policy and the tested policy are the same code.

## Run

```bash
make all          # opa fmt, opa test, template drift check, example check
kubectl apply -k policies/gatekeeper && kubectl apply -k policies/gatekeeper/constraints
```

## Results

- `opa test`: **80/80 pass**
- `scripts/check_examples.py` evaluates every example against every constraint with `opa eval`. It matches constraints by kind and uses the example namespace as the inventory.
  - Every compliant example in `examples/compliant/` (Deployment, Namespace, PVC, ResourceQuota, Service, ServiceAccount) has **0 violations**.
  - `examples/non-compliant/root-gpu-pod.yaml` is denied with **14 violations** across 4 policies: privileged root GPU container, mutable `:latest` tag from docker.io, no residency label, missing tenant labels.
  - `examples/non-compliant/us-region-pvc.yaml` is denied for `us-east-1` residency and missing labels.

The Cilium policies are syntactically valid manifests, but they have **not** been tested against a live cluster in this repository.

## License

MIT
