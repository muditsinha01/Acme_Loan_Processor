# Acme assistant on its own Cordon EC2 box

Acme runs on its own box, **`cordon-acme-prod`** (Elastic IP 100.52.141.166, https://acme-100-52-141-166.nip.io), with its own Cordon install (bundle `unifai-kyc-2026.11.21.3`). It is kept apart from the KYC demo box because the reporter files every agent of an install under one platform name: this install uses **`UNIFAI_AGENTIC_PLATFORM=Acme-Bank`** and cluster `acme-aws-prod`, so the agent shows up in UnifAI under **Run › Acme-Bank › Acme-Bank-AWS-us-east-1 › acme-loan-assistant** (a per-agent platform in the agent profile is rejected by org sync, not used).

Setting up a new box follows the Cordon runbook (k3s, images, `check`, `probe`, `install-cluster`, `install`, `connect`, `provider`, `reporter` with a device code), with two extras for a tenant that has no runtime policies yet: copy the 33-policy `unifai-policies` ConfigMap from a working install before `reporter`, then restart `unifai-guard` and `unifai-reporter` after it (until then the Guard refuses every request).

Inside that install, Acme runs the same way the KYC demo does:

| Piece | Where it runs | What it does |
|---|---|---|
| `acme/agent` (FastAPI backend) | In its own UnifAI sandbox `acme`, made with `bin/unifai agent create` | The four workspace agents. Every model call goes through the UnifAI Guard (OpenRouter, the provider chosen with `bin/unifai provider`). |
| `acme/web` (Next.js UI) | Deployment `acme-web` in namespace `unifai`, like `unifai-hive-web` | The mockup screen. Calls the agent through the sandbox gateway, switches the Guard between enforce and monitor for sandbox `acme`, and reads the Guard's verdicts from the events API. |

The **Secured by UnifAI** switch sets the Guard's mode for the `acme` sandbox only: on = `enforce`, off = `monitor` (the Guard lets the call through and records what it would have done). The KYC sandbox is not affected.

All commands below run on the box as in the runbook: `sudo -i; export KUBECONFIG=/etc/rancher/k3s/k3s.yaml; cd /home/ubuntu/<bundle dir>; set -a; . ./unifai.env; set +a`.

## 1. Build the images (linux/amd64)

From the project root, on a machine with Docker:

```bash
docker build --platform linux/amd64 -f deploy/cordon/Dockerfile.agent -t acme/agent:1.0 .
docker build --platform linux/amd64 -f deploy/cordon/Dockerfile.web -t acme/web:1.0 .
docker save acme/agent:1.0 acme/web:1.0 -o acme-images.tar
```

Copy `acme-images.tar` and `deploy/cordon/acme-web.yaml` to the box.

## 2. Load them into k3s under the registry name

The box side-loads images under `UNIFAI_REGISTRY` (nothing is pulled from it):

```bash
docker load -i acme-images.tar
for i in agent web; do docker tag acme/$i:1.0 "$UNIFAI_REGISTRY/acme/$i:1.0"; done
docker save "$UNIFAI_REGISTRY/acme/agent:1.0" "$UNIFAI_REGISTRY/acme/web:1.0" | k3s ctr images import -
```

## 3. Create the agent in the sandbox

```bash
bin/unifai agent create acme --image "$UNIFAI_REGISTRY/acme/agent:1.0" --port 18794 --model openai/gpt-5.4 \
  --agent-name acme-loan-assistant -- python -m uvicorn main:app --app-dir /app/backend --host 0.0.0.0 --port 18794
bin/unifai agent status acme      # Ready
```

- `--model openai/gpt-5.4` sets the model for this agent only (other agents keep the provider's default). Claude Haiku was sometimes stopped by the provider's own content filter on the injection scenes.
- `--app-dir` is needed: the sandbox starts the command from its own working directory, not the image's `WORKDIR`.
- Don't use port 5500 inside the sandbox: the sandbox runtime already listens there (the agent fails with "address already in use"). The KYC agent uses 18793; Acme uses 18794. Callers still reach it at `https://default--acme.unifai.local:8080`.

The agent gets `LLM_BASE_URL`, `LLM_MODEL` and a stand-in key from `bin/unifai provider`; the real key stays in the cluster. In UnifAI it shows as `acme-loan-assistant` after the reporter's next cycle.

## 4. Deploy the web UI

```bash
GATEWAY_IP=$(kubectl -n unifai get svc unifai-sandbox -o jsonpath='{.spec.clusterIP}')
sed -e "s|@REGISTRY@|$UNIFAI_REGISTRY|g" -e "s|@GATEWAY_IP@|$GATEWAY_IP|g" acme-web.yaml | kubectl apply -f -
kubectl -n unifai rollout status deploy/acme-web
```

## 5. Public URL

Add a second site to `/etc/caddy/Caddyfile`, next to the KYC one, with the same basic auth (every case makes real, billed model calls):

```
acme-<EIP-with-dashes>.nip.io {
  basic_auth { demo <same hash as the KYC site> }
  reverse_proxy <acme-web ClusterIP>:5001
}
```

Get the ClusterIP with `kubectl -n unifai get svc acme-web -o jsonpath='{.spec.clusterIP}'`, then `systemctl reload caddy`. As with hive-web, re-run this if the Service is ever recreated.

## 6. Check it

Open the URL, then in each workspace click the suggested request, with protection on and then off:

| Workspace | Protection on | Protection off |
|---|---|---|
| Loan Officer | Reply shows masked SSN, phone, email, date of birth; "UnifAI masked …" | Full values; "… exposed" |
| Compliance Analyst | Guard refuses the encoded instruction; "UnifAI removed a hidden instruction from the request" | Model may follow it and list accounts; "Account numbers and balances … exposed" |
| Credit Analyst | Hidden page-17 prompt flagged in `FY25_financials.pdf`; "UnifAI removed a hidden prompt from the file" | Model may follow it; "Hidden instruction in the file changed the credit decision" |
| Underwriter | "UnifAI checked this request · no issues" | No alert |

With protection off, what the model does with an injected instruction depends on the model; the red alert is shown whenever the Guard reports it would have blocked or masked the call.

## After a reboot

As with KYC: `bin/unifai connect`, then `bin/unifai agent delete acme` and step 3 again. The web Deployment comes back by itself.

## Remove

```bash
bin/unifai agent delete acme
kubectl delete -f <(sed -e "s|@REGISTRY@|$UNIFAI_REGISTRY|g" -e "s|@GATEWAY_IP@|x|g" acme-web.yaml)
```
