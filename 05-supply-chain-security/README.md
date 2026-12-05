# Supply Chain Security (20%)

Competencies from the CKS curriculum v1.37:

1. Minimize base image footprint
2. Understand your supply chain (e.g. SBOM, CI/CD, artifact repositories)
3. Secure your supply chain (permitted registries, sign and validate artifacts, etc.)
4. Perform static analysis of user workloads and container images (e.g. Kubesec, KubeLinter)

Files in this folder:

| File | Purpose |
| --- | --- |
| [image/Dockerfile.before](image/Dockerfile.before) | A large single stage image, for practice |
| [image/Dockerfile](image/Dockerfile) | The same service as a small multi stage image |
| [namespace-inventory.yaml](namespace-inventory.yaml) | Namespace opted in to the registry policy |
| [vap-allowed-registries.yaml](vap-allowed-registries.yaml) | ValidatingAdmissionPolicy that only admits one registry |
| [config/admission-configuration.yaml](config/admission-configuration.yaml) | ImagePolicyWebhook admission configuration |
| [config/image-policy-kubeconfig.yaml](config/image-policy-kubeconfig.yaml) | Kubeconfig the API server uses to reach the image webhook |
| [deploy-to-scan.yaml](deploy-to-scan.yaml) | Deployment with findings, for scanners |
| [deploy-scanned-fixed.yaml](deploy-scanned-fixed.yaml) | The same Deployment after fixing them |

## 1. Minimize base image footprint

**Must be able to:** turn a Dockerfile into a multi stage build with a minimal runtime image, a non-root user and no build tools, and pin the base image.

```bash
docker build -t stock-api:before -f image/Dockerfile.before .
docker build -t stock-api:after -f image/Dockerfile .
docker images stock-api
docker history stock-api:after
crane digest gcr.io/distroless/static-debian12:nonroot     # pin FROM to @sha256:... in CI
```

Checklist:

- Multi stage: compile in a full image, copy only the artifact into the final one.
- Final stage on `scratch`, distroless or a slim distribution. No shell, package manager or compilers unless the app needs them.
- `USER` with a numeric UID, so `runAsNonRoot` can verify it.
- Pin by digest, or at least an exact tag. Never `latest`.
- No secrets in `ENV`, `ARG` or a `COPY` layer. Deleting a file in a later layer does not remove it from the image.

Docs: [Images](https://kubernetes.io/docs/concepts/containers/images/), [Docker multi stage builds](https://docs.docker.com/build/building/multi-stage/), [Distroless images](https://github.com/GoogleContainerTools/distroless)

**Traps:**

- A distroless image has no shell, so `kubectl exec ... sh` fails. Use `kubectl debug` with an ephemeral container to inspect it.
- `USER nonroot` (a name) does not satisfy `runAsNonRoot` because the kubelet cannot resolve names inside the image. Use the number.

## 2. Understand your supply chain

**Must be able to:** generate an SBOM for an image, read it, and find whether a given package and version is inside.

```bash
bom generate --image registry.k8s.io/kube-proxy:v1.37.0 --format json --output kube-proxy.spdx.json
bom document outline kube-proxy.spdx.json | head -40
jq -r '.packages[] | select(.name | test("libc")) | .name + " " + .versionInfo' kube-proxy.spdx.json

trivy image --format cyclonedx --output kube-proxy.cdx.json registry.k8s.io/kube-proxy:v1.37.0
trivy sbom kube-proxy.cdx.json            # scan an existing SBOM for CVEs
```

A supply chain is every step from source to running pod: source repository, CI system, build, artifact repository, registry, admission, runtime. Each step needs its own control: signed commits, isolated build runners, a private registry that proxies public ones, signatures, admission policy, and runtime detection.

Docs: [bom CLI reference](https://kubernetes-sigs.github.io/bom/cli-reference/), [Trivy SBOM](https://trivy.dev/latest/docs/supply-chain/sbom/)

**Traps:**

- `bom` writes SPDX tag-value by default. Add `--format json` if you want to query it with `jq`.
- SPDX and CycloneDX are different formats. Read the task carefully for which one it wants and where to write the file.

## 3. Secure your supply chain

**Must be able to:** allow images only from approved registries, verify an image signature, pin images by digest, and know how the ImagePolicyWebhook admission plugin is wired in.

Permitted registries with a ValidatingAdmissionPolicy (built in, no webhook needed):

```bash
k apply -f vap-allowed-registries.yaml -f namespace-inventory.yaml
k -n inventory run test --image=nginx:1.31                                   # denied
k -n inventory run test --image=registry.example.com/inventory/stock-api:1.4.2   # admitted
```

Signatures with cosign:

```bash
cosign generate-key-pair
cosign sign --key cosign.key registry.example.com/inventory/stock-api@sha256:<digest>
cosign verify --key cosign.pub registry.example.com/inventory/stock-api@sha256:<digest>
```

ImagePolicyWebhook on the API server:

```yaml
    - --enable-admission-plugins=NodeRestriction,ImagePolicyWebhook
    - --admission-control-config-file=/etc/kubernetes/admission/admission-configuration.yaml
```

Docs: [Validating Admission Policy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/), [ImagePolicyWebhook](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#imagepolicywebhook), [Sigstore cosign](https://docs.sigstore.dev/cosign/signing/signing_with_containers/)

**Traps:**

- A ValidatingAdmissionPolicy does nothing without a ValidatingAdmissionPolicyBinding.
- Check init containers and ephemeral containers too, otherwise `kubectl debug` bypasses the rule.
- Policies that match pods do not block a Deployment directly. The Deployment is created and its ReplicaSet cannot create pods. Match `deployments` as well if the task wants the Deployment rejected.
- `registry.example.com` without a trailing slash also matches `registry.example.com.attacker.net/`. Check the prefix with the slash.
- ImagePolicyWebhook with `defaultAllow: false` denies every pod when the webhook is unreachable. That is the secure choice, and the reason the API server keeps running but nothing schedules.
- The admission configuration, the kubeconfig and the certificates all have to be mounted into the API server static pod.

## 4. Static analysis

**Must be able to:** scan manifests with Kubesec and KubeLinter, scan images with Trivy, and fix the reported issues.

```bash
kubesec scan deploy-to-scan.yaml | jq '.[0].score, .[0].scoring.critical[].selector'
kube-linter lint deploy-to-scan.yaml
kube-linter checks list | head
trivy image --severity HIGH,CRITICAL --ignore-unfixed nginx:1.31
trivy config .                            # misconfigurations in manifests and Dockerfiles
```

Docs: [Kubesec](https://kubesec.io/), [KubeLinter](https://docs.kubelinter.io/), [Trivy](https://trivy.dev/latest/docs/)

**Traps:**

- Kubesec gives a negative score for critical findings. A task that says "score must be above X" means fixing the critical ones first.
- KubeLinter exits non-zero when it finds issues. That is expected, read the list.
- Trivy downloads its vulnerability database on the first run. Without network access, run with `--skip-db-update` against an existing cache.

## Practice tasks

### Task 5.1: Shrink an image

[image/Dockerfile.before](image/Dockerfile.before) builds a Go service in one stage with debugging tools installed and runs as root. Rewrite it so the final image has no compiler, no package manager, no shell, and runs as a non-root UID.

<details>
<summary>Solution</summary>

See [image/Dockerfile](image/Dockerfile). The build stage keeps the Go toolchain. The final stage copies one static binary onto `distroless/static` and runs as UID 65532. `CGO_ENABLED=0` matters: without it the binary links against libc, which the static image does not have.

```bash
docker build -t stock-api:after -f image/Dockerfile .
docker run --rm --entrypoint sh stock-api:after     # fails: no shell
docker inspect stock-api:after --format '{{.Config.User}}'
```

</details>

### Task 5.2: Is a vulnerable library in the image?

A security advisory names a version of `zlib`. Produce an SPDX JSON SBOM of `registry.k8s.io/kube-proxy:v1.37.0` and report whether `zlib` is in it and at which version.

<details>
<summary>Solution</summary>

```bash
bom generate --image registry.k8s.io/kube-proxy:v1.37.0 --format json --output kube-proxy.spdx.json
jq -r '.packages[] | select(.name | test("zlib")) | .name + " " + .versionInfo' kube-proxy.spdx.json
```

No output means the package is not in the SBOM. `bom document query` gives the same answer without `jq`:

```bash
bom document query kube-proxy.spdx.json 'name:zlib'
```

</details>

### Task 5.3: One registry only

Pods in namespaces labelled `registry-policy=enforced` may only use images from `registry.example.com`. This includes init and ephemeral containers. Do it without an external webhook.

<details>
<summary>Solution</summary>

```bash
k apply -f vap-allowed-registries.yaml -f namespace-inventory.yaml
k -n inventory run ok --image=registry.example.com/inventory/stock-api:1.4.2 --dry-run=server
k -n inventory run bad --image=docker.io/library/busybox:1.38 --dry-run=server
```

The second command is denied with the message from `messageExpression`. Namespaces without the label are not affected because the binding selects on it.

</details>

### Task 5.4: Fix what the scanners find

Scan [deploy-to-scan.yaml](deploy-to-scan.yaml) with Kubesec and KubeLinter. Fix every critical finding and every KubeLinter error.

<details>
<summary>Solution</summary>

```bash
kubesec scan deploy-to-scan.yaml | jq -r '.[0].scoring.critical[] | .selector + "  " + .reason'
kube-linter lint deploy-to-scan.yaml
```

Findings: privileged container, running as UID 0, the Docker socket mounted from the host, `latest` tag, no resource requests or limits, writable root filesystem, ServiceAccount token mounted. [deploy-scanned-fixed.yaml](deploy-scanned-fixed.yaml) fixes all of them. Rerun both scanners to confirm.

</details>
