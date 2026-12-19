<div align="center">

# proton-relay

**Sync secrets from Proton Pass into Kubernetes with External Secrets Operator.**

[![Tests](https://github.com/stianmjo/proton-relay/actions/workflows/tests.yaml/badge.svg)](https://github.com/stianmjo/proton-relay/actions/workflows/tests.yaml)
[![Release](https://img.shields.io/github/v/release/stianmjo/proton-relay?color=6D4AFF)](https://github.com/stianmjo/proton-relay/releases)
[![Image](https://img.shields.io/badge/image-ghcr.io-24292f?logo=docker&logoColor=white)](https://github.com/stianmjo/proton-relay/pkgs/container/proton-relay)
[![License](https://img.shields.io/github/license/stianmjo/proton-relay?color=2ea44f)](LICENSE)

</div>

> [!NOTE]
> This project is maintained with help from AI coding tools, including code changes, pass-cli updates and Docker image releases. Every change is reviewed and approved by the maintainer before it is merged or published.

## How it works

```mermaid
flowchart LR
    A["ExternalSecret"] --> B["External Secrets<br/>Operator"]
    B -- "asks for a field" --> C["proton-relay"]
    C -- "pass-cli" --> D[("Proton Pass<br/>vault")]
    B -- "writes" --> E["Kubernetes<br/>Secret"]
```

You keep your secrets in a Proton Pass vault as **Custom items**, with one field for each value. In your cluster, an `ExternalSecret` names the item and the fields you need. External Secrets Operator (ESO) asks proton-relay for each value, proton-relay reads it from your vault with Proton's official `pass-cli`, and ESO saves it as a normal Kubernetes Secret. The relay can only read, and only from the one vault you give it.

## Before you start

- A Proton Pass plan that includes CLI access
- A Kubernetes cluster with [External Secrets Operator](https://external-secrets.io/latest/introduction/getting-started/) installed
- [`pass-cli`](https://github.com/protonpass/pass-cli) on your own computer, logged in to your account. You only need it to create the token in step 1. The relay brings its own.

## Setup

### 1. Create a vault and a read-only token

> [!IMPORTANT]
> The token is shown only once, when you create it. Copy it somewhere safe for step 2.

Create a vault in Proton Pass for your cluster, for example `Kubernetes`. Then create a personal access token (PAT) that can only read that vault:

```sh
pass-cli pat create --name "my-cluster" --expiration 1y
pass-cli pat access grant --pat-name "my-cluster" --vault-name "Kubernetes" --role viewer
```

### 2. Store the token in the cluster

```sh
read -rsp 'PAT: ' PAT; echo
kubectl create secret generic proton-relay -n external-secrets \
  --from-literal=PROTON_PASS_PERSONAL_ACCESS_TOKEN="$PAT" \
  --from-literal=BRIDGE_TOKEN="$(openssl rand -hex 32)"
unset PAT
kubectl label secret proton-relay -n external-secrets external-secrets.io/type=webhook
```

`BRIDGE_TOKEN` is a random password that ESO uses to talk to the relay. The label allows ESO to use this Secret in the secret store from step 3.

### 3. Deploy the relay

Set your vault name (`PROTON_PASS_VAULT`) in [`deploy/deployment.yaml`](deploy/deployment.yaml), then apply it together with the secret store:

```sh
kubectl apply -f deploy/deployment.yaml -f deploy/eso-secretstore.yaml
kubectl logs -n external-secrets deploy/proton-relay
```

The log should show `proton-relay ready | vault=Kubernetes`.

### 4. Add a secret to the vault

In Proton Pass, create a **Custom item** in your vault, for example `postgres` in a folder called `my-app`. Give it a field for each value your app needs, such as `username` and `password`, and use hidden fields for anything secret. You choose the field names.

The relay only reads Custom items. It refuses every other kind of item.

### 5. Sync it into Kubernetes

Point an `ExternalSecret` at the `proton-relay` store. Each key is the item's folder, its name and the field:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: postgres
  namespace: my-app
spec:
  refreshInterval: 1h
  secretStoreRef:
    kind: ClusterSecretStore
    name: proton-relay
  target:
    name: postgres
  data:
    - secretKey: password
      remoteRef:
        key: my-app/postgres/password    # folder "my-app" › item "postgres" › field "password"
```

```sh
kubectl get externalsecret postgres -n my-app     # STATUS should be SecretSynced
```

More examples are in [`deploy/externalsecret.yaml`](deploy/externalsecret.yaml).

## Writing keys

| Key | Reads |
|---|---|
| `postgres/password` | field `password` of item `postgres` at the root of the vault |
| `my-app/postgres/password` | field `password` of item `postgres` in folder `my-app` |
| `my-app/db/postgres/password` | field `password` of item `postgres` in subfolder `my-app/db` |
| `cloudflare/API.token` | field `token` in section `API` of item `cloudflare` |
| `id:<ItemID>/password` | field `password` of the item with that ID, in any folder |

- Item and folder names must match exactly. Field names don't care about upper or lower case.
- A field inside a section is written `Section.field`. The field name alone also works, and finds the first field with that name.
- The item's name and note can be read as the fields `title` and `note`.
- A two-factor (TOTP) field gives its `otpauth://` setup link, not a one-time code.
- Avoid `/` in item and folder names, and spaces in any name: the key becomes part of a web address.
- If two items or folders have the same name in the same place, the relay refuses to guess. Rename one, or use `id:`.

> [!TIP]
> To see an item's ID and field names:
> ```sh
> TOKEN=$(kubectl get secret proton-relay -n external-secrets -o jsonpath='{.data.BRIDGE_TOKEN}' | base64 -d)
> kubectl run -it --rm lookup --image=curlimages/curl -n external-secrets -- \
>   curl -s -H "Authorization: Bearer $TOKEN" http://proton-relay/fields/my-app/postgres
> ```
> This doesn't work after the network lockdown below, which only lets ESO reach the relay.

## Keeping it running

### Renew the token

The PAT expires after the time you chose in step 1. Renew it a couple of weeks before that:

```sh
pass-cli pat renew --pat-name "my-cluster" --expiration 1y
read -rsp 'New PAT: ' PAT; echo
kubectl patch secret proton-relay -n external-secrets \
  -p "{\"stringData\":{\"PROTON_PASS_PERSONAL_ACCESS_TOKEN\":\"$PAT\"}}"
unset PAT
kubectl rollout restart deploy/proton-relay -n external-secrets
```

### Update the relay

New versions are listed on the [releases page](https://github.com/stianmjo/proton-relay/releases). Read the release notes first: a new major version, such as 4.0.0 after 3.x, can need changes on your side. Then set the new version in the `image:` line of `deploy/deployment.yaml` and apply it again:

```sh
kubectl apply -f deploy/deployment.yaml
```

## Optional: health checks and network lockdown

> [!WARNING]
> Port 8080 also serves secrets. Don't point an uptime monitor at it.

To monitor the relay safely, add a health-only sidecar on port 8081 and limit who can reach which port:

1. Add the sidecar container, its volumes and the `8081` Service port to `deploy/deployment.yaml`. The comments at the top of [`deploy/health-proxy.yaml`](deploy/health-proxy.yaml) have the exact blocks.
2. In [`deploy/networkpolicy.yaml`](deploy/networkpolicy.yaml), set your monitor's namespace and label.
3. Apply everything:

   ```sh
   kubectl apply -f deploy/health-proxy.yaml -f deploy/networkpolicy.yaml -f deploy/deployment.yaml
   ```

Then monitor `http://proton-relay.external-secrets.svc:8081/health`. Only ESO can reach port 8080, only your monitor can reach 8081, and the relay can only make DNS and HTTPS requests to the internet.

<details>
<summary><b>Configuration</b></summary>
<br>

| Variable | Default | Description |
|---|---|---|
| `PROTON_PASS_PERSONAL_ACCESS_TOKEN` | required | PAT with viewer access to the vault |
| `PROTON_PASS_VAULT` | required | Vault name |
| `BRIDGE_TOKEN` | required | Shared password between ESO and the relay |
| `CACHE_TTL_SECONDS` | `60` | How long a value is cached, `0` turns caching off |
| `PASS_CLI_TIMEOUT_SECONDS` | `60` | Max time for one pass-cli call |
| `LOCK_WAIT_SECONDS` | `90` | Max time a request waits in line before `503` |
| `LOGIN_BACKOFF_SECONDS` | `300` | Wait after a failed login before trying again |
| `LOG_LEVEL` | `INFO` | `DEBUG` adds pass-cli error details |

</details>

<details>
<summary><b>API and status codes</b></summary>
<br>

| Endpoint | Needs `BRIDGE_TOKEN` | Returns |
|---|---|---|
| `GET /health` | no | `200` while the process is running |
| `GET /ready` | no | `200` once the startup login has succeeded |
| `GET /secret/<key>` | yes | `{"value": "..."}` |
| `GET /fields/<item key>` | yes | the item's ID and field names, never values |

| Code | Meaning |
|---|---|
| `400` | malformed key |
| `401` | wrong `BRIDGE_TOKEN` |
| `403` | no token sent, or the item isn't a Custom item |
| `404` | item, folder or field not found |
| `409` | ambiguous key: two items or folders share the name |
| `500` | `PROTON_PASS_VAULT` doesn't match a vault the token can read |
| `502` | pass-cli error |
| `503` | can't log in to Proton, or too busy |
| `504` | pass-cli timed out |

</details>

<details>
<summary><b>Troubleshooting</b></summary>
<br>

- **Pod exits at startup with `Login to Proton Pass failed`.** Check that the PAT is correct and not expired, and that your plan includes CLI access.
- **`Configured vault not found`.** `PROTON_PASS_VAULT` must match the vault name exactly, and the PAT must have access to it.
- **`403` for a key.** The item isn't a Custom item. Create a Custom item with the same fields and point the key at it.
- **`409` for a key.** Two items or folders have the same name in the same place. Rename one, or use `id:<ItemID>`.
- **More detail.** Set `LOG_LEVEL=DEBUG` to log pass-cli's error messages.

</details>

## License

[MIT](LICENSE). Provided as is, without warranty. Use at your own risk.

Not affiliated with or endorsed by Proton AG. Proton and Proton Pass are trademarks of Proton AG.
