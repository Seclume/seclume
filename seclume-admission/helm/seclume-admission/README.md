# seclume-admission Helm chart

The admission webhook of [seclume-admission](../../), as a chart. Pods that ask for it by
annotation get two things:
- a dump folder, with a sidecar that redacts every heap dump and Flight Recorder recording
  where it lies;
- the SPIFFE Workload API socket.

See [DIAGNOSTICS.md](../../../DIAGNOSTICS.md#injected-by-annotation-the-admission-webhook) for
what is injected and why.

```sh
./mvnw -pl seclume-admission,seclume-heapcheck -am package -DskipTests
seclume-admission/deploy/build-image.sh registry.example/seclume-admission:0.18.0
docker push registry.example/seclume-admission:0.18.0

helm install seclume-admission seclume-admission/helm/seclume-admission \
  --namespace seclume-system --create-namespace \
  --set image.repository=registry.example/seclume-admission
kubectl label namespace shop seclume.space/inject=enabled
```

## The serving certificate

| `tls.mode` | Where the certificate comes from |
|---|---|
| `selfSigned` (default) | Helm makes a CA and a certificate on install and keeps both across upgrades, so the secret and `caBundle` always agree. Only where Helm itself installs: `helm template` and Argo CD render without the cluster, so each render makes a new CA. Until the pods have the new secret the API server cannot verify the webhook, and with `failurePolicy: Ignore` pods pass unchanged meanwhile. Use one of the two below there |
| `certManager` | cert-manager issues it (`tls.certManager.issuerRef`, or a CA the chart makes with cert-manager: a self-signed root that issues the serving certificate) and its CA injector sets `caBundle`; renewals are picked up without a restart |
| `existingSecret` | a `kubernetes.io/tls` secret of yours (`tls.existingSecret`), with its CA in `tls.caBundle` |

The webhook reads its key with seclume-keys into native memory and checks the files every
minute.

## Values

| Value | Default | |
|---|---|---|
| `image.repository` | - | required; the image from `deploy/build-image.sh` |
| `image.tag` / `image.digest` | appVersion / - | a digest wins over the tag |
| `replicaCount` | 2 | with a PodDisruptionBudget of `minAvailable: 1` |
| `webhook.failurePolicy` | `Ignore` | a webhook that cannot be reached lets the pod through |
| `webhook.namespaceSelector` | `seclume.space/inject: enabled` | only these namespaces are sent to it |
| `webhook.timeoutSeconds` | 5 | |
| `sidecar.intervalSeconds` | 10 | how often the sidecar looks at the folder |
| `sidecar.native` | false | an init container with `restartPolicy: Always` (Kubernetes 1.29+): a Job's pod can complete |
| `sidecar.memory` | 256Mi | request and limit |
| `sidecar.dumpSizeLimit` | - | the dump folder's `sizeLimit` |
| `sidecar.image` | the webhook's image | an image with Java 25 and `seclume-heapcheck.jar` |
| `spiffe.csiDriver` | `csi.spiffe.io` | |
| `spiffe.hostPath` | - | a host directory with the socket, instead of the CSI driver |
| `spiffe.namespaces` | - | with `hostPath`, required: the namespaces whose pods get the socket |
| `spiffe.mountPath`, `spiffe.socket` | `/spiffe-workload-api`, `spire-agent.sock` | |
| `networkPolicy.enabled` | false | a NetworkPolicy that admits only `networkPolicy.from` to the webhook's port |
| `networkPolicy.from` | - | with `enabled`, required: the API server's addresses, as NetworkPolicy peers |

**A `hostPath` socket is a host directory in the pod.** Pod Security admission sees it - the
`baseline` and `restricted` levels refuse a pod with a `hostPath` volume, and they judge the pod
after this webhook has added it. So `spiffe.hostPath` works only in namespaces whose level
allows it (`privileged`), and the webhook adds it only to pods of the namespaces in
`spiffe.namespaces` - without that list it refuses to start with `hostPath` set. Prefer the
SPIFFE CSI driver (`spiffe.csiDriver`), which every Pod Security level allows.

## Who may call the webhook

The webhook answers any client that speaks TLS to it; the API server's call carries no
credential the webhook checks. A pod that can reach the service can therefore send it work, and
while the webhook is kept busy, `failurePolicy: Ignore` lets pods through without what they
asked for. The webhook bounds what it reads at once (a request of at most 2 MiB, a share of its
heap for all requests together, a few reviews at a time) and refuses the rest with `503`, so it
is not run out of memory - but only a NetworkPolicy keeps other pods from calling it at all.

The API server is no pod, and where its calls come from depends on the cluster, so the chart
cannot guess it: a policy that missed it would let every pod through unchanged. Name it:

```yaml
networkPolicy:
  enabled: true
  from:
    # kubeadm, k3s, RKE2 and others: the API server runs on the control-plane nodes,
    # and its calls come from their addresses.
    - ipBlock: {cidr: 10.0.0.0/24}
    # Clusters whose API server reaches pods through Konnectivity (GKE, AKS and others):
    # its calls come from the agent pods.
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}
      podSelector: {matchLabels: {k8s-app: konnectivity-agent}}
```

The policy admits these peers on the webhook's port only. Most network plugins let the node's
own traffic through, which the kubelet's health checks need; where yours does not, add the
nodes' addresses. Check with `kubectl create --dry-run=server` on an annotated pod that the
webhook still answers - the pod comes back with `seclume.space/injected`.

The pod runs as non-root with a read-only root file system and no capabilities
(`podSecurityContext`, `securityContext`).
