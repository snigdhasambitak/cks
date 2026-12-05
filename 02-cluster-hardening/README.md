# Cluster Hardening (15%)

Competencies from the CKS curriculum v1.37:

1. Use Role Based Access Controls to minimize exposure
2. Exercise caution in using service accounts, e.g. disable defaults, minimize permissions on newly created ones
3. Restrict access to Kubernetes API
4. Upgrade Kubernetes to avoid vulnerabilities

Files in this folder:

| File | Purpose |
| --- | --- |
| [namespace.yaml](namespace.yaml) | Namespace used by the examples |
| [rbac-report-reader.yaml](rbac-report-reader.yaml) | ServiceAccount, Role scoped to one ConfigMap, RoleBinding |
| [sa-default-no-automount.yaml](sa-default-no-automount.yaml) | Stop the default ServiceAccount from mounting tokens |
| [pod-projected-token.yaml](pod-projected-token.yaml) | Short lived token with a custom audience |
| [config/authentication-config.yaml](config/authentication-config.yaml) | Allow anonymous access to health endpoints only |

## 1. RBAC

**Must be able to:** grant the smallest set of verbs on the smallest set of resources, check the result with `kubectl auth can-i`, and find bindings that grant too much.

```bash
k -n finance create role read-report-config --verb=get --resource=configmaps --resource-name=report-settings
k -n finance create rolebinding report-reader --role=read-report-config --serviceaccount=finance:report-reader

k auth can-i get configmap/report-settings -n finance --as=system:serviceaccount:finance:report-reader   # yes
k auth can-i list configmaps -n finance --as=system:serviceaccount:finance:report-reader                 # no
k auth can-i --list -n finance --as=system:serviceaccount:finance:report-reader

k get clusterrolebindings -o json \
  | jq -r '.items[] | select(.roleRef.name=="cluster-admin") | .metadata.name + " -> " + ([.subjects[]? | .kind + ":" + .name] | join(","))'
```

Docs: [Using RBAC authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/), [RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)

**Traps:**

- `list` and `watch` on Secrets return the full Secret data. Granting `list` is the same as granting read on every Secret in scope.
- `resourceNames` cannot limit `create` or `deletecollection`. For `list` and `watch` it only matches requests that carry a `metadata.name` field selector, so a plain `kubectl get configmaps` is still denied.
- A RoleBinding can reference a ClusterRole. The permissions then apply only in the binding's namespace. A ClusterRoleBinding applies them everywhere.
- `escalate`, `bind`, `impersonate`, and `create` on `pods` or `pods/exec` are privilege escalation paths. Treat them like cluster-admin.
- `roleRef` is immutable. To change it, delete and recreate the binding.

## 2. Service accounts

**Must be able to:** stop token automounting, give each workload its own ServiceAccount, and mount a short lived token with a specific audience when a pod really needs one.

```bash
k apply -f sa-default-no-automount.yaml
k -n finance create serviceaccount report-reader
k -n finance create token report-reader --audience=vault --duration=1h
k -n finance exec report-job -- cat /var/run/secrets/tokens/vault-token | cut -d. -f2 | base64 -d 2>/dev/null
```

Docs: [Configure Service Accounts for Pods](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/), [Managing Service Accounts](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)

**Traps:**

- `automountServiceAccountToken` exists on the ServiceAccount and on the pod spec. The pod setting wins.
- A pod with `automountServiceAccountToken: false` can still mount a token through a projected volume. That is the right way to give it a scoped token.
- Kubernetes no longer creates long lived token Secrets for ServiceAccounts. If you find a Secret of type `kubernetes.io/service-account-token`, someone created it on purpose. Question it.
- Changing a ServiceAccount does not change running pods. Restart the workload to drop a token that is already mounted.

## 3. Restrict access to the Kubernetes API

**Must be able to:** turn off anonymous access without breaking health checks, keep the API server off public ports, use the Node authorizer and the NodeRestriction admission plugin, and find who can reach the API.

```bash
grep -E 'anonymous-auth|authorization-mode|enable-admission-plugins|authentication-config' \
  /etc/kubernetes/manifests/kube-apiserver.yaml
k get svc kubernetes -n default -o jsonpath='{.spec.type}{"\n"}'          # must be ClusterIP
curl -sk https://<control-plane-ip>:6443/api/v1/namespaces                # 401 or 403 expected
```

Example API server flags:

```yaml
    - --authorization-mode=Node,RBAC
    - --enable-admission-plugins=NodeRestriction
    - --authentication-config=/etc/kubernetes/authn/authentication-config.yaml
```

Docs: [Controlling access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/), [Anonymous authenticator configuration](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#anonymous-authenticator-configuration), [NodeRestriction](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#noderestriction)

**Traps:**

- `--anonymous-auth=false` also blocks anonymous liveness probes on `/livez`, so the kubeadm API server pod starts failing its probes. Use the `anonymous` block of an AuthenticationConfiguration to allow only the health paths, as in [config/authentication-config.yaml](config/authentication-config.yaml).
- You cannot set `--anonymous-auth` and the `anonymous` field of the AuthenticationConfiguration at the same time. Pick one.
- A file passed to the API server must also be mounted into its static pod: a `hostPath` volume plus a `volumeMount`. Forgetting the mount is the most common reason the API server does not come back.
- A Service of type NodePort or LoadBalancer pointing at the API server exposes it outside the cluster. Look for it in every namespace.

## 4. Upgrade Kubernetes

**Must be able to:** upgrade a kubeadm cluster by one minor version, control plane first, then each worker, one node at a time.

```bash
# control plane
apt-mark unhold kubeadm && apt-get update && apt-get install -y kubeadm='1.37.*' && apt-mark hold kubeadm
kubeadm upgrade plan
kubeadm upgrade apply v1.37.x
k drain cp-1 --ignore-daemonsets
apt-mark unhold kubelet kubectl && apt-get install -y kubelet='1.37.*' kubectl='1.37.*' && apt-mark hold kubelet kubectl
systemctl daemon-reload && systemctl restart kubelet
k uncordon cp-1

# each worker
k drain worker-1 --ignore-daemonsets
ssh worker-1
apt-mark unhold kubeadm kubelet && apt-get install -y kubeadm='1.37.*' kubelet='1.37.*' && apt-mark hold kubeadm kubelet
kubeadm upgrade node
systemctl daemon-reload && systemctl restart kubelet
exit
k uncordon worker-1
```

Docs: [Upgrading kubeadm clusters](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/kubeadm-upgrade/), [Version skew policy](https://kubernetes.io/releases/version-skew-policy/), [Changing the package repository](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/change-package-repository/)

**Traps:**

- The pkgs.k8s.io repositories are per minor version. If `apt-cache madison kubeadm` does not show the new minor, update the repository line in `/etc/apt/sources.list.d/kubernetes.list` first.
- You can only skip patch versions, never minor versions.
- Run `kubeadm upgrade apply` on the first control plane node only. Other control plane nodes and workers use `kubeadm upgrade node`.
- The kubelet may lag the API server, never lead it. Upgrade the control plane before any kubelet.

## Practice tasks

### Task 2.1: A reader that can only read one thing

In namespace `finance`, create ServiceAccount `report-reader`. It must be able to `get` the ConfigMap `report-settings` and `get` or `list` pods. It must not be able to read any other ConfigMap or any Secret.

<details>
<summary>Solution</summary>

```bash
k apply -f namespace.yaml -f rbac-report-reader.yaml
SA=system:serviceaccount:finance:report-reader
k auth can-i get configmap/report-settings -n finance --as=$SA     # yes
k auth can-i get configmap/other -n finance --as=$SA               # no
k auth can-i list pods -n finance --as=$SA                         # yes
k auth can-i get secrets -n finance --as=$SA                       # no
k auth can-i get pods -n default --as=$SA                          # no
```

</details>

### Task 2.2: Remove a cluster-admin shortcut

Someone bound `cluster-admin` to ServiceAccount `ci-deployer` in namespace `build` so pipelines "just work". The pipeline only creates and updates Deployments and Services in namespace `storefront`. Replace the binding with the least access that keeps the pipeline working.

<details>
<summary>Solution</summary>

```bash
k get clusterrolebindings -o json \
  | jq -r '.items[] | select(.subjects[]? | .kind=="ServiceAccount" and .name=="ci-deployer") | .metadata.name'
k delete clusterrolebinding <name-from-above>

k -n storefront create role ci-deployer \
  --verb=get,list,watch,create,update,patch --resource=deployments.apps,services
k -n storefront create rolebinding ci-deployer --role=ci-deployer --serviceaccount=build:ci-deployer

SA=system:serviceaccount:build:ci-deployer
k auth can-i patch deployments -n storefront --as=$SA     # yes
k auth can-i get secrets -n storefront --as=$SA           # no
k auth can-i create deployments -n default --as=$SA       # no
```

The binding lives in `storefront`, the subject in `build`. That is allowed: the subject namespace and the binding namespace are independent.

</details>

### Task 2.3: No tokens unless asked for

In namespace `finance` no pod should receive a ServiceAccount token by default. Pod `report-job` needs a token for an external secrets service with audience `vault` that expires after one hour. It must not receive the default API token.

<details>
<summary>Solution</summary>

```bash
k apply -f sa-default-no-automount.yaml -f rbac-report-reader.yaml -f pod-projected-token.yaml
k -n finance exec report-job -- ls /var/run/secrets/kubernetes.io/serviceaccount 2>&1   # no such directory
k -n finance exec report-job -- cat /var/run/secrets/tokens/vault-token \
  | cut -d. -f2 | base64 -d 2>/dev/null | jq '{aud, exp}'
```

The `aud` claim shows `vault`. The API server rejects this token because its audience is not the API server.

</details>

### Task 2.4: Upgrade one minor version

The cluster runs v1.36 with one control plane node and one worker. Upgrade both to the latest v1.37 patch without draining both nodes at the same time.

<details>
<summary>Solution</summary>

Follow section 4 in order: control plane node first (`kubeadm upgrade apply`), then the worker (`kubeadm upgrade node`). Verify:

```bash
k get nodes
kubeadm version -o short
k -n kube-system get pods -o wide
```

All nodes show `v1.37.x` and `Ready`. Both nodes are schedulable again.

</details>
