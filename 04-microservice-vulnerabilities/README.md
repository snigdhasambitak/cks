# Minimize Microservice Vulnerabilities (20%)

Competencies from the CKS curriculum v1.37:

1. Use appropriate pod security standards
2. Manage Kubernetes secrets
3. Understand and implement isolation techniques (multi-tenancy, sandboxed containers, etc.)
4. Implement Pod-to-Pod encryption (Cilium, Istio)

Files in this folder:

| File | Purpose |
| --- | --- |
| [namespace-checkout.yaml](namespace-checkout.yaml) | Namespace that enforces the restricted standard |
| [deploy-restricted.yaml](deploy-restricted.yaml) | Deployment that passes the restricted standard |
| [deploy-noncompliant.yaml](deploy-noncompliant.yaml) | Deployment that fails it, for practice |
| [secret-volume.yaml](secret-volume.yaml) | Immutable Secret mounted read only as a file |
| [config/encryption-config.yaml](config/encryption-config.yaml) | Encryption at rest for Secrets |
| [tenant-intake.yaml](tenant-intake.yaml) | Tenant namespace with quota and default limits |
| [runtimeclass-gvisor.yaml](runtimeclass-gvisor.yaml) | RuntimeClass for gVisor |
| [pod-gvisor.yaml](pod-gvisor.yaml) | Pod running in the gVisor sandbox |
| [pod-user-namespace.yaml](pod-user-namespace.yaml) | Pod running in its own user namespace |
| [istio-peerauthentication-strict.yaml](istio-peerauthentication-strict.yaml) | Strict mTLS for one namespace |
| [config/cilium-wireguard-values.yaml](config/cilium-wireguard-values.yaml) | Helm values for Cilium WireGuard encryption |

## 1. Pod security standards

**Must be able to:** label a namespace for Pod Security Admission, read the warnings, and change a workload until it passes `baseline` or `restricted`.

```bash
k label ns checkout pod-security.kubernetes.io/enforce=restricted --overwrite
k label --dry-run=server --overwrite ns --all pod-security.kubernetes.io/enforce=restricted   # which namespaces would break
k apply -f deploy-noncompliant.yaml          # warning lists every violation
k -n checkout get rs                          # Deployment exists, ReplicaSet has 0 pods
k -n checkout describe rs -l app=cart-legacy | grep -A3 FailedCreate
```

What `restricted` requires on every container (init and ephemeral included):

| Field | Value |
| --- | --- |
| `runAsNonRoot` | `true` |
| `allowPrivilegeEscalation` | `false` |
| `capabilities.drop` | `["ALL"]`, only `NET_BIND_SERVICE` may be added |
| `seccompProfile.type` | `RuntimeDefault` or `Localhost` |
| Volumes | configMap, csi, downwardAPI, emptyDir, ephemeral, persistentVolumeClaim, projected, secret only |

`baseline` blocks the obvious escapes: `privileged`, `hostPID`, `hostIPC`, `hostNetwork`, `hostPath`, host ports, and added capabilities beyond the default set.

Docs: [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/), [Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/), [Enforce standards with namespace labels](https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-namespace-labels/)

**Traps:**

- Enforcement applies to pods. A Deployment is accepted with a warning, and its ReplicaSet then fails to create pods. Look at the ReplicaSet events.
- Labelling a namespace does not evict pods that already run. Restart the workload to see whether it still passes.
- `runAsNonRoot: true` with an image that runs as root fails at container start (`CreateContainerConfigError`), not at admission. Set `runAsUser` or use an image that runs as a numeric non-root user.
- Pod Security Policy was removed in v1.25. Pod Security Admission is the built in replacement.

## 2. Manage Kubernetes secrets

**Must be able to:** turn on encryption at rest, re-encrypt existing Secrets, prove the data in etcd is encrypted, and consume Secrets as read only files rather than environment variables.

```bash
head -c 32 /dev/urandom | base64          # key for aescbc
mkdir -p /etc/kubernetes/enc
vim /etc/kubernetes/enc/encryption-config.yaml
# kube-apiserver.yaml:
#   - --encryption-provider-config=/etc/kubernetes/enc/encryption-config.yaml
#   plus a hostPath volume and volumeMount for /etc/kubernetes/enc
k get secrets -A -o json | k replace -f -   # rewrite every Secret with the new provider

ETCDCTL_API=3 etcdctl \
  --cacert /etc/kubernetes/pki/etcd/ca.crt \
  --cert /etc/kubernetes/pki/apiserver-etcd-client.crt \
  --key /etc/kubernetes/pki/apiserver-etcd-client.key \
  get /registry/secrets/checkout/payment-gateway | hexdump -C | head
```

The value must start with `k8s:enc:aescbc:v1:key1`. Plain text means the Secret was written before encryption was on, or the API server did not load the file.

Docs: [Encrypting confidential data at rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/), [Good practices for Kubernetes Secrets](https://kubernetes.io/docs/concepts/security/secrets-good-practices/), [KMS provider](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/)

**Traps:**

- Providers are tried in order for writes. The first one encrypts. `identity` first means nothing is encrypted.
- Keep `identity: {}` last while migrating, otherwise the API server cannot read Secrets written before the change.
- `aescbc` and `secretbox` keep the key on the control plane disk. KMS v2 is what you would use in production. Know how it differs, and practise with the local providers since they need no external service.
- Secrets in environment variables are inherited by child processes and show up in crash dumps and debug output. Prefer a volume with `readOnly: true`.
- A Secret file is owned by root. With `defaultMode: 0400` a non-root container cannot read it. Set `fsGroup` on the pod and use `0440`, as in [secret-volume.yaml](secret-volume.yaml).
- `immutable: true` stops accidental edits and reduces watch load. To change the value you delete and recreate the Secret.

## 3. Isolation techniques

**Must be able to:** run a pod in a sandboxed runtime through a RuntimeClass, run a pod in its own user namespace, and separate tenants with namespaces, quotas, network policies and RBAC.

```bash
# on the node, containerd 2.x with config version 3
cat >> /etc/containerd/config.toml <<'TOML'
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runsc]
  runtime_type = "io.containerd.runsc.v1"
TOML
systemctl restart containerd

k apply -f runtimeclass-gvisor.yaml -f tenant-intake.yaml -f pod-gvisor.yaml
k -n intake exec sandboxed-parser -- dmesg | head -3     # gVisor prints its own kernel messages
k -n intake exec sandboxed-parser -- uname -r

k apply -f pod-user-namespace.yaml
k -n intake exec userns-demo -- cat /proc/self/uid_map    # not "0 0 4294967295"
```

Docs: [Runtime Class](https://kubernetes.io/docs/concepts/containers/runtime-class/), [gVisor with containerd](https://gvisor.dev/docs/user_guide/containerd/quick_start/), [User namespaces](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/), [Multi-tenancy](https://kubernetes.io/docs/concepts/security/multi-tenancy/)

**Traps:**

- `handler` in the RuntimeClass must match the runtime name in the containerd config (`runsc`), not the RuntimeClass name.
- A RuntimeClass is cluster scoped. The pod references it with `runtimeClassName`.
- If the handler is not configured on the node the pod is scheduled to, it fails with a sandbox creation error. Use `scheduling.nodeSelector` on the RuntimeClass to keep such pods on prepared nodes.
- User namespaces (`hostUsers: false`) are stable since v1.36. They need Linux 6.3 or newer and containerd 2.0 or newer on the node.
- A namespace is not a security boundary by itself. Tenancy needs RBAC, NetworkPolicy, ResourceQuota and Pod Security together.

## 4. Pod-to-Pod encryption

**Must be able to:** turn on transparent encryption between pods with Cilium, or enforce mutual TLS between workloads with Istio, and verify that it is active.

Cilium with WireGuard:

```bash
helm upgrade cilium cilium/cilium -n kube-system --reuse-values \
  -f config/cilium-wireguard-values.yaml
k -n kube-system rollout restart ds/cilium
k -n kube-system exec ds/cilium -- cilium-dbg status | grep Encryption
```

Istio with strict mTLS:

```bash
k apply -f istio-peerauthentication-strict.yaml
k -n orders rollout restart deploy             # pods need the sidecar
k -n orders get pods -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.containers[*].name}{"\n"}{end}'
k -n legacy exec deploy/client -- curl -s -o /dev/null -w '%{http_code}\n' http://api.orders:8080/   # fails, no client cert
```

Docs: [Cilium WireGuard encryption](https://docs.cilium.io/en/stable/security/network/encryption-wireguard/), [Istio mutual TLS migration](https://istio.io/latest/docs/tasks/security/authentication/mtls-migration/), [Istio PeerAuthentication](https://istio.io/latest/docs/reference/config/security/peer_authentication/)

**Traps:**

- Cilium WireGuard encrypts pod to pod traffic between nodes by default. Node to node traffic needs `encryption.nodeEncryption=true` in addition.
- An Istio PeerAuthentication named `default` in the root namespace (usually `istio-system`) applies to the whole mesh. In a workload namespace it applies to that namespace only.
- `STRICT` rejects plain text from clients without a sidecar. Move through `PERMISSIVE` first in a real migration.
- Pods created before the namespace got `istio-injection=enabled` have no sidecar until they are recreated.

## Practice tasks

### Task 4.1: Make a namespace restricted and keep the app running

Namespace `checkout` must enforce the `restricted` standard pinned to v1.37 and warn on the same level. Deployment `cart-legacy` must end up running there, as far as the application allows.

<details>
<summary>Solution</summary>

```bash
k apply -f namespace-checkout.yaml
k apply -f deploy-noncompliant.yaml     # warnings: hostPID, privileged, allowPrivilegeEscalation, capabilities, runAsNonRoot, seccompProfile
```

The image `nginx:1.31` runs as root and binds port 80, so it cannot pass `restricted` without a change. Switch to an image that runs as a non-root user and drop the host settings. [deploy-restricted.yaml](deploy-restricted.yaml) shows the result.

```bash
k -n checkout delete deploy cart-legacy
k apply -f deploy-restricted.yaml
k -n checkout get pods -l app=cart
```

</details>

### Task 4.2: Encrypt Secrets at rest

Secrets in etcd are stored in plain text. Encrypt all Secrets with `aescbc`, including the ones that already exist, and show proof from etcd.

<details>
<summary>Solution</summary>

```bash
KEY=$(head -c 32 /dev/urandom | base64)
mkdir -p /etc/kubernetes/enc
sed "s|REPLACE_WITH_BASE64_32_BYTE_KEY|$KEY|" config/encryption-config.yaml \
  > /etc/kubernetes/enc/encryption-config.yaml
chmod 600 /etc/kubernetes/enc/encryption-config.yaml
```

Edit `/etc/kubernetes/manifests/kube-apiserver.yaml`:

```yaml
    - --encryption-provider-config=/etc/kubernetes/enc/encryption-config.yaml
...
    volumeMounts:
    - name: enc
      mountPath: /etc/kubernetes/enc
      readOnly: true
...
  volumes:
  - name: enc
    hostPath:
      path: /etc/kubernetes/enc
      type: DirectoryOrCreate
```

```bash
watch crictl ps --name kube-apiserver
k get secrets -A -o json | k replace -f -
ETCDCTL_API=3 etcdctl --cacert /etc/kubernetes/pki/etcd/ca.crt \
  --cert /etc/kubernetes/pki/apiserver-etcd-client.crt \
  --key /etc/kubernetes/pki/apiserver-etcd-client.key \
  get /registry/secrets/checkout/payment-gateway --print-value-only | head -c 40; echo
```

The output starts with `k8s:enc:aescbc:v1:key1`.

</details>

### Task 4.3: Parse untrusted files in a sandbox

Pod `sandboxed-parser` in namespace `intake` handles user uploads. Run it under gVisor. The node already has `runsc` installed and containerd knows the handler `runsc`.

<details>
<summary>Solution</summary>

```bash
k apply -f runtimeclass-gvisor.yaml -f tenant-intake.yaml -f pod-gvisor.yaml
k -n intake get pod sandboxed-parser -o jsonpath='{.spec.runtimeClassName}{"\n"}'
k -n intake exec sandboxed-parser -- dmesg | head -2
```

`dmesg` inside gVisor prints the gVisor startup messages instead of the host kernel log. That is the quickest proof.

</details>

### Task 4.4: Only encrypted traffic into one namespace

The `orders` namespace runs in an Istio mesh. Reject all plain text traffic to its workloads while other namespaces keep working as before.

<details>
<summary>Solution</summary>

```bash
k apply -f istio-peerauthentication-strict.yaml
k -n orders rollout restart deploy
istioctl x describe pod "$(k -n orders get pod -o name | head -1 | cut -d/ -f2)" -n orders
```

The PeerAuthentication lives in `orders`, not in `istio-system`, so only that namespace is affected. A call from a pod without a sidecar now fails with a connection reset. A call from a pod in the mesh still works.

</details>
