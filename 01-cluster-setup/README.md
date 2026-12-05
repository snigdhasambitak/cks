# Cluster Setup (15%)

Competencies from the CKS curriculum v1.37:

1. Use network security policies to restrict cluster level access
2. Use CIS benchmark to review the security configuration of Kubernetes components (etcd, kubelet, kubedns, kubeapi)
3. Properly set up Ingress objects with TLS
4. Protect node metadata and endpoints
5. Verify platform binaries before deploying

Files in this folder:

| File | Purpose |
| --- | --- |
| [namespaces.yaml](namespaces.yaml) | Namespaces used by the examples |
| [netpol-default-deny.yaml](netpol-default-deny.yaml) | Deny all ingress and egress in a namespace |
| [netpol-allow-dns.yaml](netpol-allow-dns.yaml) | Allow DNS egress to CoreDNS only |
| [netpol-web-to-api.yaml](netpol-web-to-api.yaml) | Allow one tier to reach another on one port |
| [netpol-block-metadata.yaml](netpol-block-metadata.yaml) | Allow egress except the cloud metadata address |
| [ingress-tls.yaml](ingress-tls.yaml) | Ingress terminating TLS from a Secret |
| [config/kubelet-config-hardening.yaml](config/kubelet-config-hardening.yaml) | Kubelet fields that CIS checks for |

## 1. Network policies

**Must be able to:** write a default deny policy, then open exactly the flows a task asks for, using pod, namespace and IP block selectors in both directions.

```bash
k -n ledger apply -f netpol-default-deny.yaml -f netpol-allow-dns.yaml
k -n ledger get netpol
k -n ledger describe netpol default-deny-all
```

Docs: [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

**Traps:**

- Policies are additive. There is no deny rule, only "nothing selected me, so everything is allowed" or "something selected me, so only the union of the rules is allowed".
- An empty `podSelector: {}` selects every pod in the namespace. A missing `ingress:` block with `Ingress` in `policyTypes` means deny all ingress.
- `namespaceSelector` and `podSelector` in the same list item are ANDed. As two separate list items (two dashes) they are ORed. Read the indentation twice.
- Every namespace carries the label `kubernetes.io/metadata.name`, so you can select a namespace by name without adding labels.
- Once egress is denied, DNS breaks. Allow UDP and TCP 53 to CoreDNS or nothing resolves.
- A NetworkPolicy does nothing without a CNI that enforces it. Cilium and Calico do, plain flannel does not.

## 2. CIS benchmark

**Must be able to:** run kube-bench on a control plane and a worker node, read a FAIL, and fix it in the static pod manifest, the kubelet config, or file permissions.

```bash
kube-bench run --targets master          # on a control plane node
kube-bench run --targets node            # on a worker node
kube-bench run --targets master --check 1.2.17
```

Typical fixes:

| Component | Where | Example setting |
| --- | --- | --- |
| kube-apiserver | `/etc/kubernetes/manifests/kube-apiserver.yaml` | `--profiling=false`, `--authorization-mode=Node,RBAC`, `--enable-admission-plugins=NodeRestriction` |
| kube-controller-manager | `/etc/kubernetes/manifests/kube-controller-manager.yaml` | `--profiling=false`, `--terminated-pod-gc-threshold=10` |
| kube-scheduler | `/etc/kubernetes/manifests/kube-scheduler.yaml` | `--profiling=false`, `--bind-address=127.0.0.1` |
| etcd | `/etc/kubernetes/manifests/etcd.yaml` | `--client-cert-auth=true`, `--peer-client-cert-auth=true`, `--auto-tls=false` |
| kubelet | `/var/lib/kubelet/config.yaml` | See [config/kubelet-config-hardening.yaml](config/kubelet-config-hardening.yaml) |
| Files | `/etc/kubernetes/manifests/*`, `/var/lib/etcd` | `chmod 600` on manifests, `chown etcd:etcd /var/lib/etcd` |

The curriculum also lists kubedns. In practice that means CoreDNS runs with its own ServiceAccount, the default RBAC, no extra capabilities, and only the replicas you expect.

```bash
k -n kube-system get deploy coredns -o yaml | yq '.spec.template.spec.containers[0].securityContext'
```

Docs: [kube-bench](https://github.com/aquasecurity/kube-bench/blob/main/docs/running.md), [kube-apiserver flags](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/), [Kubelet config file](https://kubernetes.io/docs/tasks/administer-cluster/kubelet-config-file/), [Operating etcd](https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/)

**Traps:**

- Editing a static pod manifest restarts the component. Watch it come back with `watch crictl ps` before you move on. A typo leaves you without an API server.
- Back up the manifest outside `/etc/kubernetes/manifests/` first. A copy left inside that folder is started as a second pod.
- Kubelet changes need `systemctl restart kubelet`. Edit the existing `/var/lib/kubelet/config.yaml`, do not replace it with a snippet.
- `protectKernelDefaults: true` makes the kubelet refuse to start if the kernel settings differ from what it expects. Check `journalctl -u kubelet` after the restart.
- kube-bench output names the check number. Fix only what the task asks, then rerun that one check.

## 3. Ingress with TLS

**Must be able to:** create a TLS Secret from a certificate and key, reference it from an Ingress, and test it with curl.

```bash
openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
  -keyout tls.key -out tls.crt -subj "/CN=shop.example.internal" \
  -addext "subjectAltName=DNS:shop.example.internal"
k -n shop create secret tls shop-web-tls --cert=tls.crt --key=tls.key
k apply -f ingress-tls.yaml
curl -vk --resolve shop.example.internal:443:<node-ip> https://shop.example.internal/
```

Docs: [Ingress TLS](https://kubernetes.io/docs/concepts/services-networking/ingress/#tls), [ingress-nginx configuration](https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/)

**Traps:**

- The Secret must be in the same namespace as the Ingress and of type `kubernetes.io/tls`.
- The host in `tls.hosts` must match the host in `rules`. If it does not, the controller serves its default fake certificate.
- When the controller listens on a NodePort, `--resolve` needs that port, not 443.
- Kubernetes announced the [retirement of Ingress NGINX](https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/) in November 2025. Its docs are still on the allowed list, so expect it in the exam. For new clusters look at the Gateway API.

## 4. Protect node metadata and endpoints

**Must be able to:** stop pods from reaching the cloud metadata service, and make sure node endpoints (kubelet 10250, the read only port 10255, etcd 2379 and 2380) do not answer unauthenticated requests.

```bash
k apply -f netpol-block-metadata.yaml
k -n ledger exec deploy/ledger-web -- wget -qO- -T 2 http://169.254.169.254/ || echo blocked

curl -sk https://<node-ip>:10250/pods       # must return 401 or 403
curl -s http://<node-ip>:10255/pods         # must fail, readOnlyPort is 0
ss -tlpn | grep -E '10250|10255|2379|2380'
```

Docs: [Restricting cloud metadata API access](https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/#restricting-cloud-metadata-api-access), [Kubelet authentication and authorization](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/)

**Traps:**

- Blocking the metadata IP with an `except` only works if the policy selects the pods. Pods outside the selector still reach it.
- On AWS, IMDSv2 with a hop limit of 1 also stops pods from reaching node credentials. That is a cloud setting, not a Kubernetes one.
- `anonymous.enabled: false` without `authorization.mode: Webhook` still lets any authenticated client run commands through the kubelet.

## 5. Verify platform binaries

**Must be able to:** compare a binary on disk against the published checksum for its release, and verify a release signature with cosign.

```bash
VERSION=v1.37.0
curl -sSLO "https://dl.k8s.io/release/${VERSION}/bin/linux/amd64/kubelet.sha512"
echo "$(cat kubelet.sha512)  /usr/bin/kubelet" | sha512sum --check

cosign verify-blob kubelet \
  --signature kubelet.sig \
  --certificate kubelet.cert \
  --certificate-identity krel-staging@k8s-releng-prod.iam.gserviceaccount.com \
  --certificate-oidc-issuer https://accounts.google.com
```

Docs: [Verify signed Kubernetes artifacts](https://kubernetes.io/docs/tasks/administer-cluster/verify-signed-artifacts/), [Install kubectl, validate the binary](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/)

**Traps:**

- Check the version first with `kubelet --version` and download the checksum for that exact version and architecture.
- Binaries inside a container image (for example kube-apiserver) can be checked by copying them out: `crictl inspect` gives the PID, then `/proc/<pid>/root/usr/local/bin/kube-apiserver`.
- `sha512sum --check` needs two spaces between hash and file name.

## Practice tasks

### Task 1.1: Lock down a namespace

Namespace `ledger` runs pods labelled `app=ledger-web` and `app=ledger-api`. Deny all traffic in the namespace, then allow `ledger-web` to reach `ledger-api` on TCP 8443 and allow every pod to resolve DNS. Nothing else.

<details>
<summary>Solution</summary>

```bash
k apply -f namespaces.yaml
k apply -f netpol-default-deny.yaml -f netpol-allow-dns.yaml -f netpol-web-to-api.yaml
```

Two policies are needed for the web to api flow: an egress rule on the web pods and an ingress rule on the api pods. With only one of them the default deny still blocks the other side.

Test:

```bash
k -n ledger exec deploy/ledger-web -- nc -zvw2 ledger-api 8443     # open
k -n ledger exec deploy/ledger-web -- nc -zvw2 ledger-api 22       # blocked
k -n ledger exec deploy/ledger-api -- nc -zvw2 ledger-web 80       # blocked
```

</details>

### Task 1.2: Fix two CIS findings

kube-bench on the control plane reports that profiling is enabled on the API server. On the worker it reports that the kubelet allows anonymous requests and serves the read only port. Fix both without breaking the nodes.

<details>
<summary>Solution</summary>

Control plane:

```bash
cp /etc/kubernetes/manifests/kube-apiserver.yaml /root/kube-apiserver.yaml.bak
vim /etc/kubernetes/manifests/kube-apiserver.yaml     # add - --profiling=false
watch crictl ps --name kube-apiserver
kube-bench run --targets master | grep -i profiling
```

Worker:

```bash
vim /var/lib/kubelet/config.yaml
# authentication.anonymous.enabled: false
# authorization.mode: Webhook
# readOnlyPort: 0
systemctl restart kubelet
systemctl status kubelet
kube-bench run --targets node | grep -E '4.2.1|4.2.4'
```

The check numbers change between benchmark versions. Search the output for the text of the finding instead of trusting a remembered number.

</details>

### Task 1.3: Serve a site over HTTPS only

Service `shop-web` in namespace `shop` listens on port 80. Publish it at `shop.example.internal` over HTTPS with a self signed certificate. Plain HTTP must redirect to HTTPS.

<details>
<summary>Solution</summary>

```bash
openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
  -keyout tls.key -out tls.crt -subj "/CN=shop.example.internal" \
  -addext "subjectAltName=DNS:shop.example.internal"
k -n shop create secret tls shop-web-tls --cert=tls.crt --key=tls.key
k apply -f ingress-tls.yaml

curl -sI --resolve shop.example.internal:80:<node-ip> http://shop.example.internal/     # 308 to https
curl -sk --resolve shop.example.internal:443:<node-ip> https://shop.example.internal/ -o /dev/null -w '%{http_code}\n'
openssl s_client -connect <node-ip>:443 -servername shop.example.internal </dev/null 2>/dev/null | openssl x509 -noout -subject
```

ingress-nginx redirects to HTTPS by default once a `tls` block exists. The annotation makes the intent explicit.

</details>

### Task 1.4: Prove the kubelet binary is genuine

A worker node runs a kubelet you did not install yourself. Confirm it is the official build for its version, and report the result.

<details>
<summary>Solution</summary>

```bash
ssh worker-1
V=$(kubelet --version | awk '{print $2}')
ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m)
curl -sSLO "https://dl.k8s.io/release/${V}/bin/linux/${ARCH}/kubelet.sha512"
echo "$(cat kubelet.sha512)  $(command -v kubelet)" | sha512sum --check
```

`OK` means the file matches the release. `FAILED` means it was modified or comes from another version or architecture. On a mismatch, do not run it. Replace it from the release and restart the kubelet.

</details>
