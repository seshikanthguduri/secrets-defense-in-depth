# Runbook: responding to a leaked machine credential

The operator runbook for the machine branch of Line 3 (see
`src/defense_in_depth/machine_response.py` and
`docs/identity-response.md`). It covers credentials that belong to
workloads, not people: cloud access keys, Kubernetes service account
tokens, provider API tokens, database passwords.

The order is not negotiable: **identify, revoke at the issuer,
quarantine, replace, restart, verify, audit, restore.** Revocation
comes before quarantine because revocation stops the credential
everywhere at once, including copies nobody has found yet.
Quarantine without revocation leaves the credential alive outside
the cluster. Revocation without the rest leaves a broken workload
and a half-finished incident.

If the workload is flagged production-critical in the inventory,
stop at step 1 and page for approval instead. Critical workloads are
never auto-revoked or auto-quarantined; a human decides, on the
incident, with the blast radius in front of them.

## 1. Identify the credential

From the finding and the incident payload, pin down:

* **Fingerprint**: the credential identifier (access key ID, token
  ID, namespace/service account). Never work from the secret value;
  nobody on the incident should be handling it.
* **Inventory record**: issuer, owner team, workload, namespace,
  scope. If the credential is not in the inventory, that is a
  finding in itself: revoke manually at the issuer (step 2), then
  add the record before the incident closes.
* **Scope**: what the credential can actually do. `aws iam
  get-access-key-last-used` and the policy attached to the key's
  user or role; `kubectl auth can-i --as=system:serviceaccount:
  <namespace>:<sa> --list -n <namespace>` for a service account.

## 2. Revoke at the issuer

Pick the row for the issuer. Do this first, before touching the
workload.

| Issuer | Revocation |
|---|---|
| Cloud IAM (AWS) | `aws iam update-access-key --user-name <user> --access-key-id <id> --status Inactive`. Deactivate, do not delete yet: a deactivated key preserves the identity you need for the exposure audit, and deletion can wait for the incident to close. |
| Kubernetes SA token | Delete the legacy token Secret: `kubectl delete secret <token-secret> -n <namespace>`. Projected (bound) tokens expire on their own and cannot be replayed after expiry; a long-lived token Secret is the dangerous shape, and deleting it is the revocation. |
| Provider token (GitHub, Slack, ...) | Revoke in the provider's settings or API. For GitHub, a token whose owner is a bot account is revoked under that account; an OAuth token is revoked per installation. |
| Database password | Change the password at the database (`ALTER USER ... PASSWORD`), coordinated with the vault update in step 4 so the window where the workload holds a stale password is minutes, not hours. |

## 3. Quarantine the workload

Two shapes; the inventory record and the incident say which.

**NetworkPolicy quarantine** (workload keeps running, cannot call
out). Set the namespace and the workload's pod labels in
`k8s/quarantine-networkpolicy.yaml`, then:

```console
$ kubectl apply -f k8s/quarantine-networkpolicy.yaml
$ kubectl get networkpolicy leak-response-quarantine -n <namespace>
```

**Scale to zero** (workload stops entirely). For workloads where a
running-but-isolated pod is still a risk, or where the workload
itself is suspected of exfiltrating:

```console
$ kubectl scale deployment/<workload> --replicas=0 -n <namespace>
```

Record which shape was used, on the incident. Anything quarantined
and forgotten is tomorrow's mystery outage:

```console
$ kubectl get networkpolicy -A -l defense-in-depth/response=quarantine
```

## 4. Replace the secret through the vault

Issue the replacement credential at the issuer, store it in the
vault, and let the normal delivery path carry it to the workload.
Never paste the new credential into a manifest, a ticket, or a chat.

With External Secrets, update the value in the backing store, then
force a sync and confirm the target Secret changed:

```console
$ kubectl annotate externalsecret <name> -n <namespace> \
    force-sync=$(date +%s) --overwrite
$ kubectl get secret <name> -n <namespace> \
    -o jsonpath='{.metadata.resourceVersion}'
```

With a vault agent or CSI driver instead, update the vault path the
workload reads (`secret_ref` on the inventory record) and let the
agent refresh on its interval, or restart now and skip the wait
(step 5 does that anyway).

## 5. Rollout restart: the env-var trap

**A secret injected as an environment variable does not update
until the pod restarts.** The kubelet refreshes volume-mounted
secrets in place (within a sync period or two); environment
variables are set at container start and never change for the life
of the pod. A team that rotates a credential, watches the Secret
object update, and walks away has left every running pod using the
old, revoked credential, and will meet the incident again as a
mystery outage or, worse, conclude the revocation "did not work".

So the restart is a step, not a cleanup nicety:

```console
$ kubectl rollout restart deployment/<workload> -n <namespace>
$ kubectl rollout status deployment/<workload> -n <namespace>
```

Do it even when the secret is volume-mounted. It costs one rollout
and removes the entire class of doubt.

## 6. Verify the old credential fails

Prove the revocation, do not assume it. Each check must fail:

```console
$ AWS_ACCESS_KEY_ID=<old-id> AWS_SECRET_ACCESS_KEY=<old-secret> \
    aws sts get-caller-identity
# expect: an authentication error (SignatureDoesNotMatch or
# InvalidClientTokenId), not an identity

$ curl -s -o /dev/null -w '%{http_code}\n' \
    -H "Authorization: Bearer <old-token>" https://api.github.com/user
# expect: 401
```

For a service account token, present the old token to the API
server (`kubectl --token=<old-token> auth whoami`) and expect a
401. Record the verification, with timestamps, on the incident.
This is the same check the automated responder runs before it will
restore anything.

## 7. Audit the exposure window

Revocation closes the future. The audit covers the past: everything
the credential did between its creation (or last rotation) and the
revocation timestamp from step 2.

| Issuer | Source | What to look for |
|---|---|---|
| Cloud IAM | CloudTrail | `aws cloudtrail lookup-events` filtered on the access key ID: callers, source IPs, and actions outside the workload's normal pattern |
| Kubernetes | API server audit log | Requests authenticated as the service account: verbs and resources beyond its role, especially `secrets` reads and `pods/exec` |
| Provider | Provider usage / audit log | Calls from unusual IPs or user agents, scope use the workload never makes (writes from a read-only integration) |
| Database | Database audit log | Connections from hosts that are not the workload, off-hours access, bulk reads |

Anything found here expands the incident: new credentials to
rotate, new owners to notify, possibly a different incident
entirely. Nothing found is also a result; record it.

## 8. Restore

Only when rotation is done, the old credential is verified dead
(step 6), and the exposure audit is at least triaged:

```console
$ kubectl delete networkpolicy leak-response-quarantine -n <namespace>
$ kubectl scale deployment/<workload> --replicas=<original> -n <namespace>
$ kubectl rollout restart deployment/<workload> -n <namespace>
$ kubectl rollout status deployment/<workload> -n <namespace>
```

The restart happens again on the way back for the same reason as
step 5: pods must come up reading the replacement credential, not
whatever they were started with. Confirm the workload is healthy on
the new credential (its own logs and one real request), then close
the incident with the revocation, quarantine, verification, and
audit outcomes recorded on it.
