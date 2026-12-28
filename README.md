<div align="center">

# proton-relay

### Your secrets live in Proton Pass. Your cluster needs them. proton-relay carries them across.

A small, read-only bridge between [Proton Pass](https://proton.me/pass) and [External Secrets Operator](https://external-secrets.io), so every Kubernetes Secret comes straight from your vault.

[![Tests](https://github.com/stianmjo/proton-relay/actions/workflows/tests.yaml/badge.svg)](https://github.com/stianmjo/proton-relay/actions/workflows/tests.yaml)
[![Release](https://img.shields.io/github/v/release/stianmjo/proton-relay?color=6D4AFF)](https://github.com/stianmjo/proton-relay/releases)
[![Image](https://img.shields.io/badge/image-ghcr.io-24292f?logo=docker&logoColor=white)](https://github.com/stianmjo/proton-relay/pkgs/container/proton-relay)
[![License](https://img.shields.io/github/license/stianmjo/proton-relay?color=2ea44f)](LICENSE)

</div>

> [!NOTE]
> This project is maintained with help from AI coding tools, including code changes, pass-cli updates and Docker image releases. Every change is reviewed and approved by the maintainer before it is merged or published.

## Why proton-relay

- **Read-only, one vault.** The relay signs in with a viewer token for a single vault. It can't create, change or delete anything.
- **Nothing kept.** Every value is read fresh from Proton Pass when it is asked for. The relay keeps no copy.
- **Proton's own client.** Your vault is read with the official `pass-cli`, which comes built into the image.
- **Locked down.** The example deployment runs it as non-root on a read-only filesystem with every capability dropped, and an optional NetworkPolicy lets only ESO reach the secrets.
- **Your apps don't notice.** They get ordinary Kubernetes Secrets, kept in sync by ESO.

## How it works

```mermaid
flowchart LR
    ES["ExternalSecret"] --> ESO["External Secrets<br/>Operator"]
    ESO -- "asks for a field" --> R["proton-relay"]
    R -- "reads with pass-cli" --> V[("Proton Pass<br/>vault")]
    ESO -- "writes" --> S["Kubernetes<br/>Secret"]
    S --> A["your app"]

    classDef proton fill:#6D4AFF,stroke:#4B2FD1,color:#fff
    classDef k8s fill:#326CE5,stroke:#1F4FB8,color:#fff
    class R,V proton
    class ES,ESO,S,A k8s
```

You keep your secrets in a Proton Pass vault as **Custom items**, with one field for each value. An `ExternalSecret` in your cluster names the fields you need. External Secrets Operator (ESO) asks proton-relay for each one, the relay reads it from your vault, and ESO saves it as a normal Kubernetes Secret.

## Before you start

- A Proton Pass plan that includes CLI access
- A Kubernetes cluster with [External Secrets Operator](https://external-secrets.io/latest/introduction/getting-started/) installed
- [`pass-cli`](https://github.com/protonpass/pass-cli) on your own computer, logged in to your account. You only need it to create the token in step 1. The relay brings its own.

## Up and running in five steps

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

`BRIDGE_TOKEN` is a random password that ESO uses to talk to the relay. The label allows ESO to use this Secret in the secret store from step 3. Everything goes in the `external-secrets` namespace, next to ESO.

### 3. Deploy the relay

Get the example manifests:

```sh
git clone https://github.com/stianmjo/proton-relay.git
cd proton-relay
```

Set your vault name (`PROTON_PASS_VAULT`) in [`deploy/deployment.yaml`](deploy/deployment.yaml), then apply it together with the secret store:

```sh
kubectl apply -f deploy/deployment.yaml -f deploy/eso-secretstore.yaml
kubectl logs -n external-secrets deploy/proton-relay
```

The log should show `proton-relay ready | vault=Kubernetes`.

### 4. Add a secret to the vault

In Proton Pass, create a **Custom item** in your vault and give it a field for each value your app needs. Use hidden fields for anything secret. You choose the names:

```text
Kubernetes              vault
└── my-app              folder
    └── postgres        Custom item
        ├── username    text field
        └── password    hidden field
```

Only Custom items are served, so use one even for a plain username and password.

### 5. Sync it into Kubernetes

Point an `ExternalSecret` at the `proton-relay` store. Each key is the folder, the item and the field, written like a path:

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

That's it. Change the value in Proton Pass and the Secret follows at the next refresh. More examples are in [`deploy/externalsecret.yaml`](deploy/externalsecret.yaml).

> [!TIP]
> Don't want to wait for the refresh? Ask ESO to sync now:
> ```sh
> kubectl annotate externalsecret postgres -n my-app force-sync=$(date +%s) --overwrite
> ```

## Key cheat sheet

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

The example deployment runs the `latest` image, so a restart pulls the newest release:

```sh
kubectl rollout restart deploy/proton-relay -n external-secrets
```

> [!IMPORTANT]
> With `latest`, every restart picks up the newest release, including a new major version that can need changes on your side. Read the [release notes](https://github.com/stianmjo/proton-relay/releases) before you restart. To choose when you update, pin a version in the `image:` line instead: `4.1` gets the fixes for 4.1, and `4.1.1` stays exactly there.

## Extra credit: health checks and network lockdown

> [!WARNING]
> Port 8080 also serves secrets. Don't point an uptime monitor at it.

Port 8081 answers `/health` and `/ready` and nothing else, so monitor `http://proton-relay.external-secrets.svc:8081/health`. To also limit who can reach which port:

1. In [`deploy/networkpolicy.yaml`](deploy/networkpolicy.yaml), set your monitor's namespace and label.
2. Apply it:

   ```sh
   kubectl apply -f deploy/networkpolicy.yaml
   ```

Then only ESO can reach port 8080, only your monitor can reach 8081, and the relay can only make DNS and HTTPS requests to the internet.

## Reference

<details>
<summary><b>Configuration</b></summary>
<br>

| Variable | Default | Description |
|---|---|---|
| `PROTON_PASS_PERSONAL_ACCESS_TOKEN` | required | PAT with viewer access to the vault |
| `PROTON_PASS_VAULT` | required | Vault name |
| `BRIDGE_TOKEN` | required | Shared password between ESO and the relay |
| `PASS_CLI_TIMEOUT_SECONDS` | `60` | Max time for one pass-cli call |
| `LOCK_WAIT_SECONDS` | `90` | Max time a request waits in line before `503` |
| `LOGIN_BACKOFF_SECONDS` | `900` | Wait after a failed login before trying again (Proton can refuse logins for about 15 minutes) |
| `HEALTH_PORT` | off | Also answer `/health` and `/ready`, and nothing else, on this port. `deploy/deployment.yaml` sets `8081` |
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
| `401` | no token sent, or the wrong `BRIDGE_TOKEN` |
| `403` | the item isn't a Custom item |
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
- **`503` and `next attempt in ...` in the log.** A login to Proton failed, and the relay waits `LOGIN_BACKOFF_SECONDS` before the next one, so Proton doesn't lock it out for longer. ESO keeps retrying, and syncs resume once a login works.
- **More detail.** Set `LOG_LEVEL=DEBUG` to log pass-cli's error messages.

</details>

## License

[MIT](LICENSE). Provided as is, without warranty. Use at your own risk.

Not affiliated with or endorsed by Proton AG. Proton and Proton Pass are trademarks of Proton AG.
