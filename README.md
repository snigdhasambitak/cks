# CKS study guide for Kubernetes v1.37

My own notes for the Certified Kubernetes Security Specialist (CKS) exam, written against the official [CKS curriculum v1.37](https://github.com/cncf/curriculum/blob/master/CKS_Curriculum%20v1.37.pdf) and the official documentation of every tool it names. Each domain folder lists what you must be able to do, the minimal commands and manifests, the docs page to open in the exam, the traps, and practice tasks with worked solutions.

This replaces an older version of this repository that targeted Kubernetes 1.25.

## Exam facts

| Fact | Value | Source |
| --- | --- | --- |
| Format | Online, proctored, performance based tasks on the command line | [CKS exam page](https://training.linuxfoundation.org/certification/certified-kubernetes-security-specialist/) |
| Tasks | 15 to 20 | [Important instructions: CKS](https://docs.linuxfoundation.org/tc-docs/certification/important-instructions-cks) |
| Duration | 2 hours | [Important instructions: CKS](https://docs.linuxfoundation.org/tc-docs/certification/important-instructions-cks) |
| Passing score | 67% | [FAQ: CKA, CKAD and CKS](https://docs.linuxfoundation.org/tc-docs/certification/faq-cka-ckad-cks) |
| Kubernetes version | v1.37 | [FAQ: CKA, CKAD and CKS](https://docs.linuxfoundation.org/tc-docs/certification/faq-cka-ckad-cks) |
| Prerequisite | A passed CKA exam before attempting the CKS | [CKS exam page](https://training.linuxfoundation.org/certification/certified-kubernetes-security-specialist/) |
| Validity | 2 years | [FAQ: CKA, CKAD and CKS](https://docs.linuxfoundation.org/tc-docs/certification/faq-cka-ckad-cks) |
| Languages | English, Simplified Chinese, Japanese | [FAQ: CKA, CKAD and CKS](https://docs.linuxfoundation.org/tc-docs/certification/faq-cka-ckad-cks) |

Environment notes from the [CKS instructions](https://docs.linuxfoundation.org/tc-docs/certification/important-instructions-cks):

- Each task names a host. Connect with `ssh <host>`, then return to the base node when done. Nested ssh is not supported.
- `sudo -i` gives root on any host.
- Every host has `kubectl` with the `k` alias and completion, `yq`, `curl`, `wget` and `man`. The base node has none of them.
- Do not reboot the base node.
- Copy and paste in the terminal is `Ctrl+Shift+C` and `Ctrl+Shift+V`.
- The exam environment follows a new Kubernetes minor release within about 4 to 8 weeks of it ([FAQ](https://docs.linuxfoundation.org/tc-docs/certification/faq-cka-ckad-cks)).

The exam registration includes two attempts at the official exam simulator. Use them in the last week, after working through the tasks here.

## Domains

| Weight | Domain | Folder |
| --- | --- | --- |
| 15% | Cluster Setup | [01-cluster-setup](01-cluster-setup/README.md) |
| 15% | Cluster Hardening | [02-cluster-hardening](02-cluster-hardening/README.md) |
| 10% | System Hardening | [03-system-hardening](03-system-hardening/README.md) |
| 20% | Minimize Microservice Vulnerabilities | [04-microservice-vulnerabilities](04-microservice-vulnerabilities/README.md) |
| 20% | Supply Chain Security | [05-supply-chain-security](05-supply-chain-security/README.md) |
| 20% | Monitoring, Logging and Runtime Security | [06-runtime-security](06-runtime-security/README.md) |

## Allowed documentation

From [Resources allowed: CKS](https://docs.linuxfoundation.org/tc-docs/certification/certification-resources-allowed#certified-kubernetes-security-specialist-cks). Only these, opened in the browser inside the exam VM:

- Kubernetes docs: <https://kubernetes.io/docs/> (the site search is allowed, external results are not)
- Kubernetes blog: <https://kubernetes.io/blog/>
- Falco: <https://falco.org/docs/>
- bom: <https://kubernetes-sigs.github.io/bom/cli-reference/>
- etcd: <https://etcd.io/docs/>
- NGINX Ingress Controller: <https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/>
- Cilium: <https://docs.cilium.io/>
- Istio: <https://istio.io/latest/docs/>
- Links in the Quick Reference box of each task
- Man pages and files under `/usr/share` on the exam hosts

Trivy, kube-bench, Kubesec, KubeLinter, AppArmor and gVisor docs are not on the list. Learn their basic commands before the exam, and use `--help` and `man` during it.

## How to use the practice tasks

1. Build a practice cluster with kubeadm: one control plane and one worker, Kubernetes v1.37, containerd, and a CNI that enforces NetworkPolicy (Cilium or Calico). Tasks that edit static pods, the kubelet or AppArmor need real nodes you can ssh into. A kind cluster is enough for the pure manifest tasks.
2. Read the domain README first. Then try each task without opening the solution, using only the allowed docs above.
3. Time yourself. With 15 to 20 tasks in 2 hours you have about 6 to 8 minutes per task.
4. Open the solution, compare, and redo the task a day later from scratch.
5. Manifests sit next to each README. Files under a `config/` folder are not Kubernetes objects. They go on a node (audit policy, encryption config, AppArmor and seccomp profiles, Falco rules) or into a tool (Helm values).

Namespaces, hosts and names in the tasks (`ledger`, `finance`, `worker-1` and so on) are examples. Adjust them to your cluster.

## Validation

Every pull request runs [kubeconform](https://github.com/yannh/kubeconform) in strict mode against the latest Kubernetes schemas, with the community [CRDs catalog](https://github.com/datreeio/CRDs-catalog) for Istio, and [lychee](https://github.com/lycheeverse/lychee) on all links. See [.github/workflows/validate.yml](.github/workflows/validate.yml).

## Licence

[MIT](LICENSE)
