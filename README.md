# Rempart

**Paste a Kubernetes file. See how an attacker could get in, and what to fix first.**

[**Try it in your browser**](https://khouloudby.github.io/rempart/#en) · [Français](README.fr.md) · [العربية](https://khouloudby.github.io/rempart/#ar)

Rempart checks more than 35 security rules and explains each problem in plain English, French or Arabic. It is made for people who are learning Kubernetes.

## Your file stays with you

- The check runs on your computer. There is no server and no account.
- The page has a Content Security Policy that blocks connections to any other site (`connect-src 'none'`).
- It loads no outside font, script or tracker.
- **Do not take my word for it:** download this repository, go offline and open `index.html`. It still works.

For company files, use the offline copy or the command line. Whatever the tool, remove real passwords first.

## What makes it different

Most scanners give you a list. Rempart links the objects in your file (Ingress, Service, workload, service account, role) and shows the possible attack path, with the fix that cuts each step:

```text
The attacker comes in through Ingress site
> They use a flaw in boutique
> They read a password written in the file
> They escape the container and control the server
> With the key of the default account, they control the whole cluster
```

This is a possible scenario, not proof: it assumes the app has a flaw.

## Command line

Requires Node.js 18 or later. Nothing leaves your machine.

```bash
npm install -g github:khouloudby/rempart

rempart scan k8s/                                        # a file or a whole folder
rempart scan k8s/ --severity CRITICAL,HIGH --exit-code 1 # block a pipeline
rempart scan k8s/ --format json                          # for another program
rempart fix app.yaml > app-fixed.yaml                    # the original is not changed
```

It also reads the output of other tools:

```bash
kubectl get deploy,svc,ingress -o yaml | rempart scan -
kubectl kustomize overlays/dev | rempart scan -
helm template ./chart | rempart scan -
```

## Sort the flaws found by Trivy

Trivy lists the flaws in an image. `rempart triage` tells you which to fix first: it checks whether the app is open to the outside and what an attacker could reach next.

```bash
trivy image --format json -o site.json boutique/site:1.0
rempart triage k8s/ site.json
```

| Order | When |
|---|---|
| Now | critical or high, fix available, app open to the outside |
| Next | critical or high, fix available, no way in seen |
| Later | medium, low or unknown |

Flaws with no fix are listed separately. System packages are grouped, because rebuilding the image fixes them together. Try it from this repository: `rempart triage demo-trivy/app.yaml demo-trivy/site.json demo-trivy/rapports.json`.

This is an order, not proof. Rempart does not know whether your code uses the weak part. It recognises Ingress, Gateway API, Traefik IngressRoute, LoadBalancer, NodePort and host ports, not other ways in (Istio, tunnels, external proxies). For analysis of a running cluster, see [KubeHound](https://github.com/DataDog/KubeHound) and [Kubescape](https://github.com/kubescape/kubescape).

## GitHub Actions

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: khouloudby/rempart@main
    with:
      path: k8s/
      min: "70"
```

For real use, replace `main` with a full commit SHA.

## Accept a risk, with a reason

Some apps really need a risky setting. Say so in the file. Without a reason, the rule still fails, and accepted exceptions stay visible in the report:

```yaml
metadata:
  annotations:
    rempart/ignore: "privileged, host-path"
    rempart/reason: "Network agent, reviewed by the platform team"
```

The attack path is still shown.

## Tested on real projects

Version 0.9 was run on 290 public files from [kubernetes/examples](https://github.com/kubernetes/examples), [Argo CD](https://github.com/argoproj/argo-cd), [Online Boutique](https://github.com/GoogleCloudPlatform/microservices-demo) and [ingress-nginx](https://github.com/kubernetes/ingress-nginx), with no crash. This run revealed a false alarm on `prometheus-adapter`, now fixed and covered by a test. It does not measure how many problems Rempart misses.

## Limits

- This is a small set of rules. [Trivy](https://github.com/aquasecurity/trivy) and [Kubescape](https://github.com/kubescape/kubescape) check far more. Use them for production.
- Rempart reads files only. It does not scan images itself or watch a cluster.
- The corrected file loses its comments. Test it before you use it.

## Feedback

False alarm, missing rule or unclear explanation? Please [open an issue](https://github.com/khouloudby/rempart/issues). Remove passwords and private names from your example first.

## About

Built by Khouloud Ben Yemna, with AI assistance. MIT licence. The flaws in `demo-trivy` come from Trivy's own test reports (Apache 2.0). The `vendor` folder contains js-yaml (MIT) and the Red Hat and Cairo fonts (SIL Open Font License).
