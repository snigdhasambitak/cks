# System Hardening (10%)

Competencies from the CKS curriculum v1.37:

1. Minimize host OS footprint (reduce attack surface)
2. Using least-privilege identity and access management
3. Minimize external access to the network
4. Appropriately use kernel hardening tools such as AppArmor, seccomp

Files in this folder:

| File | Purpose |
| --- | --- |
| [namespace.yaml](namespace.yaml) | Namespace used by the examples |
| [config/apparmor-deny-write](config/apparmor-deny-write) | AppArmor profile that blocks writes to system paths |
| [deploy-apparmor.yaml](deploy-apparmor.yaml) | Deployment using that profile |
| [config/seccomp-audit.json](config/seccomp-audit.json) | Seccomp profile that only logs syscalls |
| [config/seccomp-deny-chmod.json](config/seccomp-deny-chmod.json) | Seccomp profile that blocks chmod |
| [pod-seccomp-runtime-default.yaml](pod-seccomp-runtime-default.yaml) | Pod with the runtime default seccomp profile |
| [pod-seccomp-audit.yaml](pod-seccomp-audit.yaml) | Pod with the logging profile from the node |
| [pod-seccomp-localhost.yaml](pod-seccomp-localhost.yaml) | Pod with the blocking profile from the node |

## 1. Minimize host OS footprint

**Must be able to:** find what listens on a node, map a port to a process and a package, then stop, disable and remove what is not needed.

```bash
ss -tulpn                                   # listening sockets with PIDs
lsof -i :21                                 # who owns a port
systemctl list-units --type=service --state=running
systemctl list-unit-files --state=enabled
systemctl disable --now vsftpd
dpkg -S "$(readlink -f /proc/<pid>/exe)"    # which package installed the binary
apt-get purge -y vsftpd
lsmod                                       # loaded kernel modules
echo "blacklist dccp" > /etc/modprobe.d/blacklist-dccp.conf
```

Docs: [Securing a cluster](https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/), [Linux kernel security constraints for pods](https://kubernetes.io/docs/concepts/security/linux-kernel-security-constraints/)

**Traps:**

- `systemctl stop` alone comes back on the next reboot. Use `disable --now`, and `mask` if something else might start it.
- Killing the process is not enough when a systemd unit restarts it. Find the unit with `systemctl status <pid>`.
- Do not remove packages the kubelet or the container runtime depend on. Check with `apt-cache rdepends --installed <pkg>` first.

## 2. Least privilege identity and access management

**Must be able to:** find who can log in to a node and who has root, remove what is not needed, and run workloads as non-root users.

```bash
getent passwd | awk -F: '$3 >= 1000 {print $1, $7}'
getent group sudo
cat /etc/sudoers /etc/sudoers.d/*
usermod -s /usr/sbin/nologin olduser && passwd -l olduser
deluser olduser sudo
find / -xdev -perm -4000 -type f 2>/dev/null       # setuid binaries
```

In pods, least privilege means `runAsNonRoot`, a fixed `runAsUser`, `allowPrivilegeEscalation: false` and `capabilities.drop: ["ALL"]`. Domain 4 covers the full restricted profile.

On a cloud provider the node identity (instance role) also counts. Nodes should only hold the permissions the kubelet and the CNI need. Workloads that need cloud access should use workload identity, not the node role.

Docs: [Security context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/), [Pod security standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

**Traps:**

- A user in group `docker` or with access to the containerd socket is root on the node.
- `sudo -l -U <user>` shows the effective sudo rules for a user, including files under `/etc/sudoers.d/`.

## 3. Minimize external access to the network

**Must be able to:** limit which ports a node exposes, find NodePort and LoadBalancer Services, and keep control plane ports private.

```bash
k get svc -A -o wide | grep -E 'NodePort|LoadBalancer'
ufw default deny incoming
ufw allow from 10.0.0.0/16 to any port 6443 proto tcp
ufw allow 22/tcp
ufw enable && ufw status numbered
nft list ruleset | head -50
```

Ports a kubeadm node needs: 6443 (API server), 2379 and 2380 (etcd, control plane only), 10250 (kubelet), 10257 and 10259 (controller manager and scheduler, localhost by default), 30000 to 32767 (NodePorts) when you use them.

Docs: [Ports and protocols](https://kubernetes.io/docs/reference/networking/ports-and-protocols/)

**Traps:**

- Enable the host firewall only after you allowed SSH and the node ports above. Locking yourself out of the exam node costs the whole task.
- kube-proxy and the CNI write their own iptables or nftables rules. Do not flush the ruleset.

## 4. AppArmor and seccomp

**Must be able to:** load an AppArmor profile on the right node, reference it from a pod, put a seccomp profile where the kubelet finds it, and prove both are in effect.

AppArmor:

```bash
ssh worker-1
cp apparmor-deny-write /etc/apparmor.d/k8s-deny-write
apparmor_parser -r /etc/apparmor.d/k8s-deny-write
aa-status | grep k8s-deny-write
exit
k apply -f namespace.yaml -f deploy-apparmor.yaml
k -n billing exec deploy/invoice-renderer -- cat /proc/1/attr/current     # k8s-deny-write (enforce)
k -n billing exec deploy/invoice-renderer -- touch /etc/test               # Permission denied
```

Seccomp:

```bash
ssh worker-1
mkdir -p /var/lib/kubelet/seccomp/profiles
cp seccomp-deny-chmod.json /var/lib/kubelet/seccomp/profiles/
exit
k apply -f pod-seccomp-localhost.yaml
k -n billing exec seccomp-no-chmod -- chmod 600 /tmp     # Operation not permitted
k -n billing exec seccomp-no-chmod -- grep Seccomp /proc/1/status   # Seccomp: 2
```

Docs: [Restrict a container's access to resources with AppArmor](https://kubernetes.io/docs/tutorials/security/apparmor/), [Restrict a container's syscalls with seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/)

**Traps:**

- AppArmor is set with `securityContext.appArmorProfile`. The old `container.apparmor.security.beta.kubernetes.io` annotation is deprecated. Expect to convert it.
- `localhostProfile` for AppArmor is the profile name inside the file (`profile k8s-deny-write`), not the file name.
- `localhostProfile` for seccomp is a path relative to `/var/lib/kubelet/seccomp/`.
- The profile must exist on the node where the pod lands. Pin the pod with a `nodeSelector` or load the profile on every node. If it is missing the container fails with `CreateContainerError`.
- A `deny` rule in AppArmor always wins over an allow rule, whatever the order.
- Without a seccomp profile a container runs `Unconfined` unless the kubelet was started with `seccompDefault: true`. RuntimeDefault is the safe baseline.

## Practice tasks

### Task 3.1: An FTP server nobody asked for

Node `worker-1` listens on TCP 21. Find what owns the port, stop it permanently and remove the software.

<details>
<summary>Solution</summary>

```bash
ssh worker-1
ss -tlpn | grep ':21 '
systemctl status <pid>                      # shows the unit, for example vsftpd.service
systemctl disable --now vsftpd
dpkg -S "$(readlink -f /proc/<pid>/exe)"
apt-get purge -y vsftpd
ss -tlpn | grep ':21 ' || echo "port closed"
```

</details>

### Task 3.2: A renderer that cannot change the system

Deployment `invoice-renderer` in namespace `billing` must not write to system directories, but still needs `/tmp`. Write an AppArmor profile for that, load it on `worker-1`, and apply it to the Deployment.

<details>
<summary>Solution</summary>

Use [config/apparmor-deny-write](config/apparmor-deny-write). It allows file access, then denies writes under the system paths. `/tmp` is not listed, so writes there still work.

```bash
scp config/apparmor-deny-write worker-1:/tmp/
ssh worker-1 'sudo cp /tmp/apparmor-deny-write /etc/apparmor.d/k8s-deny-write && sudo apparmor_parser -r /etc/apparmor.d/k8s-deny-write && sudo aa-status | grep k8s-deny-write'
k apply -f namespace.yaml -f deploy-apparmor.yaml
k -n billing rollout status deploy/invoice-renderer
k -n billing exec deploy/invoice-renderer -- sh -c 'touch /tmp/x && echo tmp-ok'
k -n billing exec deploy/invoice-renderer -- touch /usr/x      # Permission denied
```

</details>

### Task 3.3: Find out what a workload calls, then block one call

Run a pod in `billing` with a seccomp profile that only logs syscalls, so you can see what it uses. Then run a second pod that is allowed everything except changing file permissions.

<details>
<summary>Solution</summary>

```bash
ssh worker-1 'sudo mkdir -p /var/lib/kubelet/seccomp/profiles'
scp config/seccomp-audit.json config/seccomp-deny-chmod.json worker-1:/tmp/
ssh worker-1 'sudo cp /tmp/seccomp-*.json /var/lib/kubelet/seccomp/profiles/'
```

Logging pod:

```bash
k apply -f pod-seccomp-audit.yaml
ssh worker-1 'sudo journalctl -k | grep -i "type=1326" | tail'
```

Each line shows a `syscall=` number. `ausyscall <number>` translates it if the audit tools are installed.

Blocking pod:

```bash
k apply -f pod-seccomp-localhost.yaml
k -n billing exec seccomp-no-chmod -- sh -c 'touch /tmp/f && chmod 600 /tmp/f'   # Operation not permitted
```

</details>
