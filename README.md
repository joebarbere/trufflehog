# TruffleHog: HCSEC-2026-64 incident build

> **Unofficial.** This is a fork of [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog)
> for one purpose: finding secrets in Terraform state during and after the HashiCorp
> HCSEC-2026-64 incident. It adds a `terraformcloud` source that is
> [proposed upstream](https://github.com/trufflesecurity/trufflehog/pull/5683) but not merged.
> For everything else, use official TruffleHog. Upstream's README is on the
> [`main` branch](https://github.com/joebarbere/trufflehog/tree/main).

## The incident

Summarized from HashiCorp's [security bulletin](https://discuss.hashicorp.com/t/78844)
and [status page](https://status.hashicorp.com). Read those for the current state; this
summary reflects them as of December 11, 2026.

| Date (UTC) | |
|---|---|
| Dec 5 | HashiCorp identifies malicious activity in its CI systems. |
| Dec 7, 18:51 | HCSEC-2026-64 published: investigating possible access to build, signing and distribution credentials; new releases restricted; indicators of compromise published. |
| Dec 8, 21:49 | Update: no evidence the signing key was exfiltrated, no unauthorized release signing Dec 4–8, no evidence that published releases were compromised. Investigation continues. |
| Dec 9, 16:13 | **HashiCorp identifies unauthorized access within the HCP Terraform environment** and suspends HCP Terraform. Self-managed products (Terraform, Vault, Consul, Nomad, Packer, Boundary) are stated to be not impacted. |
| Dec 11, 18:25 | Update: **"a small subset of customers have been impacted"** and HashiCorp has notified them directly. HCP Terraform stays suspended during "security hardening activities in preparation for service restoration"; no timeline given. |

HashiCorp says a small subset of customers were impacted and have been told directly. It
has not said what data was involved: state, variables, tokens or anything else. If your
organization hasn't been contacted, you are probably not in that subset, but the checks
below are cheap insurance until HashiCorp says more.

### Why Terraform state matters here

State stores every resource attribute in plain text, **including values marked
`sensitive`**: that marking only hides them from CLI output. Access keys, private keys,
service account keys, connection strings and provider tokens created or read by
Terraform all end up in state, and stay in every older state version.

So while the scope is unknown, the useful question is: *if someone could read our
state, what would they have?* Answer it now, so that you can rotate the dangerous
credentials early, or rotate quickly if HashiCorp later confirms that your data was
affected.

## Response checklist

From HashiCorp's bulletin:

- [ ] Review activity logs for suspicious activity, including the indicators below.
- [ ] Pin providers with [dependency lock files](https://developer.hashicorp.com/terraform/language/files/dependency-lock) (`.terraform.lock.hcl`, committed).
- [ ] Get providers only from official channels (the Terraform Registry).
- [ ] Temporarily avoid automated upgrades of Terraform, providers and other HashiCorp software.

For state held in HCP Terraform:

- [ ] **Inventory secrets in state** with one of the methods below. Start with copies
      you already have, since HCP Terraform is down.
- [ ] Rotate what is found, **verified (live) secrets first**. Removing a secret from state does
      not remove it from older versions or backups.
- [ ] Rotate HCP Terraform credentials that live outside state: team and organization API
      tokens, agent pool tokens, and cloud credentials stored as **sensitive variables**.
      Those can't be read back through the API, so no scanner can find them, but they were
      stored in HCP Terraform all the same.
- [ ] When the service returns, scan again with `--all-state-versions`, and review your
      organization's audit trail.

**Indicators of compromise** (from the bulletin, defanged):
`154.192.25[.]245`, `32.197.127[.]15`, `84.75.40[.]249`, `euploading[.]com`, `app.lhr[.]life`

## Ways to check

**While HCP Terraform is down**, scan the copies you already have:

| What | How |
|---|---|
| State files, backups, `errored.tfstate`, `.terraform` backend cache, `*.tfvars` on laptops, CI caches, artifact stores | [`tfstate-scan local DIR`](https://github.com/joebarbere/tfstate-scan#tfstate-scan-local) |
| State in other backends (S3, GCS, azurerm, …) | `terraform state pull \| trufflehog stdin`, or [`tfstate-scan local DIR --pull`](https://github.com/joebarbere/tfstate-scan#tfstate-scan-local) for many root modules at once |
| A state file someone exported | `trufflehog filesystem terraform.tfstate` |

All of these work with **official TruffleHog**. The [tfstate-scan](https://github.com/joebarbere/tfstate-scan)
repository has the wrapper, shell recipes and a GitHub Actions example.

**When HCP Terraform is back**, scan state where it lives:

| What | How |
|---|---|
| Every workspace and every state version, findings labelled with workspace and serial | **This build:** `trufflehog terraformcloud --org=ORG --all-state-versions` |
| The same with official TruffleHog | [`tfstate-scan remote --org ORG --all-versions`](https://github.com/joebarbere/tfstate-scan#tfstate-scan-remote) |
| Only the current state, small enough to read before running | [`recipes/hcp-api-curl.sh`](https://github.com/joebarbere/tfstate-scan/blob/main/recipes/hcp-api-curl.sh) |

**HCP Terraform tokens found while the service is down:** TruffleHog checks whether a
token is live by calling `app.terraform.io`. Official TruffleHog reports every such token
as *unverified* while that call fails, which reads as "dead" even when the token works.
**This build** reports them with a verification error instead (`Verification issue:
i/o timeout`, or `VerificationError` in JSON), and `--results=unknown` lists only those.
Either way, treat them as live until you can check them.

What none of these can find: sensitive variable values (the API never returns them), and
generated passwords such as `random_password` results, which have no recognizable format.
Those still have to be rotated by inventory, not by scanning.

## If you use Vault with HCP Terraform

HashiCorp says self-hosted Vault is not affected and has verified the Vault release
binaries; it is still checking Vault plugins, so hold off on Vault and plugin upgrades.
For HCP Vault Dedicated, follow the status page. The exposure is
through the **connections between HCP Terraform and your Vault**, self-hosted or HCP:

| Connection | What could be exposed | What to do |
|---|---|---|
| Vault credentials stored in HCP Terraform (`VAULT_TOKEN`, AppRole `role_id`/`secret_id`, usually as sensitive variables) | The credentials themselves. Sensitive variables can't be read back, so no scan finds them | Revoke those tokens and rotate the AppRole secret IDs, from your own records |
| [Dynamic provider credentials](https://developer.hashicorp.com/terraform/cloud-docs/workspaces/dynamic-provider-credentials/vault-configuration): a Vault JWT auth method trusting HCP Terraform's workload identity tokens | Whatever those roles grant, to anyone able to obtain such a token | Check the Vault audit log for logins through that auth mount since December 5. HCP Terraform has been suspended since December 9, so **any login through it after that is suspicious**. Consider disabling those roles until HashiCorp reports back |
| Secrets read from Vault by Terraform (`vault_kv_secret_v2` and `vault_generic_secret` data sources, `vault_approle_auth_backend_role_secret_id`, `vault_token`) | The secret values, in plain text, in every state version | Scan state (above), rotate what is found, and switch to the Vault provider's ephemeral resources (Terraform 1.10+) so secrets stop landing in state |

Also search the Vault audit log for the indicators of compromise above. TruffleHog's
existing Vault detectors find service tokens (`hvs.`) and batch tokens (`hvb.`) in state
and files.

## Using this build

### Install

Download an archive from [Releases](https://github.com/joebarbere/trufflehog/releases)
and check it against `checksums.txt`:

```sh
sha256sum --check --ignore-missing checksums.txt
tar -xzf trufflehog_*_linux_amd64.tar.gz
```

The binaries are not signed. To build from source instead (Go 1.27+):

```sh
git clone -b incident/hcsec-2026-64 https://github.com/joebarbere/trufflehog
cd trufflehog && go build -o trufflehog .
```

**Self-update is disabled** in this build: upstream's updater would replace it with an
official release that lacks the `terraformcloud` source. Check back here for updates.

### Scan HCP Terraform or Terraform Enterprise

```sh
export TFE_TOKEN=...          # user or team token that can read state versions

trufflehog terraformcloud --org=acme                         # current state, every workspace
trufflehog terraformcloud --org=acme --all-state-versions    # full history
trufflehog terraformcloud --org=acme --include-variables     # plus non-sensitive variables
trufflehog terraformcloud --org=acme --include-workspaces='prod-*' --results=verified
trufflehog terraformcloud --endpoint=https://tfe.example.com --org=acme
```

| Flag | |
|---|---|
| `--endpoint` | Instance URL, default `https://app.terraform.io` (also `TFE_ADDRESS`). HTTPS only, except localhost. |
| `--token` | Also `TFE_TOKEN` or `TF_TOKEN_<host>`. |
| `--org` | Repeatable. Required for team and organization tokens. |
| `--include-workspaces` / `--exclude-workspaces` | Glob patterns, repeatable. |
| `--all-state-versions` | Every state version, not only the current one. |
| `--include-variables` | Workspace variables and variable sets (non-sensitive values only). |

The token is sent only to the endpoint and, for HCP Terraform, to `archivist.terraform.io`
where state is stored. State downloads are capped at 512 MiB. Full details are in the
[source's README](pkg/sources/terraformcloud/README.md).

## What this branch is

`incident/hcsec-2026-64` is upstream `main` with these merged, plus commits that
disable self-update and replace this README:

| Branch | Upstream status |
|---|---|
| [`feat/terraform-cloud-source`](https://github.com/joebarbere/trufflehog/tree/feat/terraform-cloud-source) | [PR #5683](https://github.com/trufflesecurity/trufflehog/pull/5683), awaiting review |
| [`feat/terraform-cloud-variables`](https://github.com/joebarbere/trufflehog/tree/feat/terraform-cloud-variables) | stacked on #5683, to be proposed after it |
| [`fix/terraform-cloud-token-verification`](https://github.com/joebarbere/trufflehog/tree/fix/terraform-cloud-token-verification) | not proposed yet: HCP Terraform tokens that can't be checked are reported as unknown, not unverified |

The branch is rebuilt from those branches rather than developed on directly. Once they
are merged upstream, use an official TruffleHog release instead.

Issues with this build: open one [here](https://github.com/joebarbere/trufflehog/issues),
not upstream. TruffleHog is licensed under [AGPL-3.0](LICENSE).
