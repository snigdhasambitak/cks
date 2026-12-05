# Monitoring, Logging and Runtime Security (20%)

Competencies from the CKS curriculum v1.37:

1. Perform behavioral analytics to detect malicious activities
2. Detect threats within physical infrastructure, apps, networks, data, users and workloads
3. Investigate and identify phases of attack and bad actors within the environment
4. Ensure immutability of containers at runtime
5. Use Kubernetes audit logs to monitor access

Files in this folder:

| File | Purpose |
| --- | --- |
| [config/falco_rules.local.yaml](config/falco_rules.local.yaml) | Custom Falco rules: package manager, shell, writes below /etc |
| [config/audit-policy.yaml](config/audit-policy.yaml) | Audit policy with different levels per resource |
| [namespace.yaml](namespace.yaml) | Namespace used by the examples |
| [deploy-immutable.yaml](deploy-immutable.yaml) | Deployment with a read only root filesystem |

## 1. Behavioral analytics with Falco

**Must be able to:** find where Falco runs and logs, read its alerts, write or change a rule in the local rules file, and reload Falco.

```bash
systemctl list-units 'falco*'                    # service name depends on the driver
journalctl -u 'falco*' -f
ls /etc/falco/                                   # falco.yaml, falco_rules.yaml, falco_rules.local.yaml, rules.d/
grep -A5 '^rules_files' /etc/falco/falco.yaml
vim /etc/falco/falco_rules.local.yaml
falco --dry-run                                  # validates config and rules without starting
systemctl restart 'falco*'
```

To change a shipped rule without editing `falco_rules.yaml`, override it in the local file, which loads later:

```yaml
- rule: Terminal shell in container
  condition: and not k8s.ns.name = "debug-tools"
  override:
    condition: append
```

Docs: [Falco rules](https://falco.org/docs/concepts/rules/basic-elements/), [Overriding rules](https://falco.org/docs/concepts/rules/overriding/), [Supported fields](https://falco.org/docs/reference/rules/supported-fields/), [Falco outputs](https://falco.org/docs/concepts/outputs/)

**Traps:**

- Never edit `falco_rules.yaml`. Package upgrades overwrite it. Use `falco_rules.local.yaml` or a file in `rules.d/`.
- The order of `rules_files` in `falco.yaml` decides what overrides what. Overrides must load after the rule they change.
- An output field that does not exist makes Falco refuse to load the rule. Check the name in the supported fields list.
- When a task asks for alerts in a file, set `file_output` in `falco.yaml` (`enabled: true`, `filename`) instead of redirecting journal output.

## 2. Detect threats across the environment

**Must be able to:** connect a signal (a Falco alert, an audit event, a strange process on a node) to the pod and workload behind it, across node, network and API.

```bash
crictl ps                                        # containers on this node
crictl inspect <container-id> | jq -r '.status.labels["io.kubernetes.pod.name"], .status.labels["io.kubernetes.pod.namespace"]'
crictl inspect <container-id> | jq '.info.pid'
ps -o pid,user,cmd --ppid <pid>
ls -l /proc/<pid>/exe
cat /proc/<pid>/environ | tr '\0' '\n'
ss -tnp | grep <pid>                             # network connections of that process
```

Docs: [crictl](https://kubernetes.io/docs/tasks/debug/debug-cluster/crictl/), [Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)

**Traps:**

- Falco reports a container ID with 12 characters. `crictl inspect` accepts the short ID.
- `kubectl logs` shows what the application wrote, not what an attacker ran. Use Falco and the audit log for that.

## 3. Investigate phases of attack

**Must be able to:** place what you see on a timeline (initial access, execution, persistence, privilege escalation, lateral movement, exfiltration), find the actor, and contain the workload without destroying evidence you are asked for.

Useful mapping when reading alerts:

| Phase | What it looks like here |
| --- | --- |
| Initial access | Exposed dashboard or NodePort, a vulnerable image, stolen kubeconfig |
| Execution | `kubectl exec`, shell spawned in a container, new process from a web server |
| Persistence | Package installed, file written below `/etc`, new CronJob or DaemonSet |
| Privilege escalation | Privileged pod, `hostPath` to `/`, new ClusterRoleBinding |
| Credential access | Reads of ServiceAccount tokens, `list secrets` in the audit log |
| Exfiltration | Outbound connections from pods that should only answer requests |

Falco rules carry MITRE ATT&CK tags (`mitre_execution`, `mitre_persistence` and so on), so `tags` in an alert names the phase.

Containment:

```bash
k -n payments scale deploy receipt-web --replicas=0                   # stop it, keep the spec
k -n payments label pod <pod> quarantine=true                         # pair with a deny-all NetworkPolicy on that label
k cordon <node>                                                       # if the node itself is suspect
```

Docs: [Falco default and local rules](https://falco.org/docs/concepts/rules/default-custom/), [MITRE ATT&CK containers matrix](https://attack.mitre.org/matrices/enterprise/containers/)

**Traps:**

- Deleting a pod managed by a Deployment brings an identical one back. Scale the owner to zero.
- Read what the task wants recorded (pod name, container ID, user) before you delete anything.

## 4. Immutability of containers at runtime

**Must be able to:** make the root filesystem read only, give the app writable `emptyDir` mounts only where it needs them, and remove ways to change the container after start.

```bash
k apply -f namespace.yaml -f deploy-immutable.yaml
k -n payments exec deploy/receipt-web -- touch /usr/share/nginx/html/x    # Read-only file system
k -n payments exec deploy/receipt-web -- touch /tmp/x                      # works, emptyDir
```

Pieces of an immutable container:

- `readOnlyRootFilesystem: true`
- `emptyDir` volumes for the paths the app writes (often `/tmp`, cache and pid directories)
- `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, non-root user
- No shell or package manager in the image (see the supply chain domain)
- No `kubectl exec` rights for humans in production namespaces

Docs: [Security context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/), [emptyDir](https://kubernetes.io/docs/concepts/storage/volumes/#emptydir)

**Traps:**

- Many images write to more paths than you expect. Check `k logs` after the change and add an `emptyDir` for each path in the error.
- `privileged: true` lets a process remount the root filesystem read write. Immutability needs both settings.
- A startup script that edits files at boot breaks with a read only root. Move those files into an `emptyDir` or a ConfigMap.

## 5. Kubernetes audit logs

**Must be able to:** write an audit policy, enable it on the API server with log rotation, and query the log for who did what.

```yaml
    - --audit-policy-file=/etc/kubernetes/audit/policy.yaml
    - --audit-log-path=/var/log/kubernetes/audit/audit.log
    - --audit-log-maxage=7
    - --audit-log-maxbackup=3
    - --audit-log-maxsize=100
...
    volumeMounts:
    - name: audit-policy
      mountPath: /etc/kubernetes/audit/policy.yaml
      readOnly: true
    - name: audit-log
      mountPath: /var/log/kubernetes/audit/
...
  volumes:
  - name: audit-policy
    hostPath:
      path: /etc/kubernetes/audit/policy.yaml
      type: File
  - name: audit-log
    hostPath:
      path: /var/log/kubernetes/audit/
      type: DirectoryOrCreate
```

```bash
jq -c 'select(.objectRef.resource=="secrets" and .verb=="delete")
  | {time: .requestReceivedTimestamp, user: .user.username, ns: .objectRef.namespace, name: .objectRef.name}' \
  /var/log/kubernetes/audit/audit.log
```

Levels, from least to most data: `None`, `Metadata`, `Request`, `RequestResponse`. Stages: `RequestReceived`, `ResponseStarted`, `ResponseComplete`, `Panic`.

Docs: [Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/), [Audit policy reference](https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/)

**Traps:**

- The first matching rule wins. Put narrow rules first and the catch all last.
- `Request` and `RequestResponse` on Secrets write the Secret values into the log. Use `Metadata` for Secrets.
- `resources` needs the API group. RBAC objects are in `rbac.authorization.k8s.io`, core objects in `""`.
- Changing only the policy file is not picked up. Restart the API server by moving its manifest out of `/etc/kubernetes/manifests/` and back, or by touching it.
- If the log path directory is not mounted, the API server does not start.

## Practice tasks

### Task 6.1: Who installed a package?

Falco runs on all nodes. Add a rule that fires when a package manager runs inside a container, with the container ID, pod name and namespace in the output. Trigger it, find the workload, and stop it while keeping its Deployment.

<details>
<summary>Solution</summary>

```bash
ssh worker-1
cat config/falco_rules.local.yaml >> /etc/falco/falco_rules.local.yaml   # or copy the rule you need
falco --dry-run && systemctl restart 'falco*'
exit

k -n payments create deploy drift --image=nginx:1.31
k -n payments exec deploy/drift -- apt-get update

ssh worker-1 "journalctl -u 'falco*' --since '5 min ago' | grep 'Package manager'"
k -n payments scale deploy drift --replicas=0
```

The alert gives `pod=` and `ns=`. Use `k -n payments get pod <pod> -o jsonpath='{.metadata.ownerReferences[0].name}'` to go from the pod to its ReplicaSet, and from there to the Deployment.

</details>

### Task 6.2: Turn on audit logging

Enable audit logging on the API server. Keep at most 3 rotated files of 100 MB for 7 days. Log Secret access at `Metadata`, RBAC changes with full request and response, deletes in namespace `payments` with the request body, nothing for health checks, and everything else at `Metadata`.

<details>
<summary>Solution</summary>

```bash
mkdir -p /etc/kubernetes/audit /var/log/kubernetes/audit
cp config/audit-policy.yaml /etc/kubernetes/audit/policy.yaml
cp /etc/kubernetes/manifests/kube-apiserver.yaml /root/kube-apiserver.yaml.bak
vim /etc/kubernetes/manifests/kube-apiserver.yaml        # flags and mounts from section 5
watch crictl ps --name kube-apiserver
k -n payments create secret generic probe --from-literal=a=b
k -n payments delete secret probe
tail -n 5 /var/log/kubernetes/audit/audit.log | jq -c '{verb, user: .user.username, res: .objectRef.resource, level}'
```

The delete of the Secret shows `level: Metadata`, not `Request`. The Secret rule comes first and wins. That is the point: no Secret data in the log even for deletes in `payments`.

</details>

### Task 6.3: Read only web server

Deployment `receipt-web` in `payments` must not be able to change its own files. The web server still has to start and serve.

<details>
<summary>Solution</summary>

```bash
k apply -f namespace.yaml -f deploy-immutable.yaml
k -n payments rollout status deploy/receipt-web
k -n payments logs deploy/receipt-web | tail -3
k -n payments exec deploy/receipt-web -- sh -c 'echo x > /etc/nginx/conf.d/x.conf'   # Read-only file system
```

The unprivileged nginx image keeps its pid file and temp directories under `/tmp`, so one `emptyDir` is enough. Another image may need more mounts. The logs tell you which.

</details>

### Task 6.4: Who deleted the Secret?

Secret `card-processor` in namespace `payments` disappeared. Audit logging is on. Find who deleted it and when, and write the answer to `/root/secret-deleted-by.txt` as `<user> <timestamp>`.

<details>
<summary>Solution</summary>

```bash
jq -r 'select(.verb=="delete" and .objectRef.resource=="secrets"
              and .objectRef.namespace=="payments" and .objectRef.name=="card-processor"
              and .stage=="ResponseComplete")
       | .user.username + " " + .requestReceivedTimestamp' \
  /var/log/kubernetes/audit/audit*.log > /root/secret-deleted-by.txt
cat /root/secret-deleted-by.txt
```

Search the rotated files too. The API server renames them to `audit-<timestamp>.log`, so `audit*.log` covers all of them. If the user is a ServiceAccount (`system:serviceaccount:<ns>:<name>`), find which pod used it with `.userAgent` and `.sourceIPs` from the same event.

</details>
