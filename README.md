# Microsoft Perception Recon Agent permissions helper

An **unofficial adaptation**, not Microsoft-supported code, of the permission assignment approach in [Microsoft's Recon Agent setup guide](https://learn.microsoft.com/en-us/security/agentic-security/recon-agent-setup). See also [what Recon Agent does](https://learn.microsoft.com/en-us/security/agentic-security/recon-agent).

[`ReconAgent-Permissions.ps1`](ReconAgent-Permissions.ps1) assigns the same eight Microsoft Graph **application** permissions and four Azure built-in RBAC roles, but allows explicit **management-group, subscription, or resource-group** targets. Permission sets are `All` (default), `Azure`, or `Graph`.

**Scope matters:** Microsoft's documented setup uses subscription-wide read access and its script targets subscriptions. Management groups are a convenient production-wide option, **not a Microsoft prerequisite**. Resource-group grants can limit collection or fail to meet playbook requirements; this helper does **not** establish support for complete RG-scoped assessments. Inherited access at any level still needs validation in a real Recon session. Assignment verification is not a playbook run.

## Prerequisites

- PowerShell **7.2+** and [Azure CLI](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli) (`az` on `PATH`). No Graph/Az PowerShell modules are required.
- A configured Perception tenant and a Recon **agent identity**, created in the Microsoft Defender portal. Human setup requires **Security Admin**; see Microsoft's guide for service prerequisites.
- Get the Recon **object/principal ID** from **Defender -> Perception -> Agents -> Recon -> Identity**. This is `AgentId`, **not** the application/client ID. Agent identities may be represented as `microsoft.graph.agentIdentity` with `servicePrincipalType: ServiceIdentity`; the helper does not require the type `Application`.
- For Graph grants, the grantor needs **Privileged Role Administrator** in Entra ID (or equivalent authorized administrative access).
- For Azure grants, the grantor needs **Owner**, **User Access Administrator**, **Role Based Access Control Administrator**, or equivalent `Microsoft.Authorization/roleAssignments/write` access at each target or an ancestor. Conditions, deny assignments, PIM activation, and other restrictions still apply. The grantor must also be able to read target scopes, role assignments, and the agent's Graph service-principal record (even in Azure-only mode); Graph mode additionally reads Graph app-role definitions and assignments. Do not grant extra agent permissions to fix a grantor access error.

Activate required roles, then explicitly sign in:

```powershell
az login --tenant "<tenant-guid>" --allow-no-subscriptions
```

The script requires an existing correct-tenant CLI session, fails if it cannot read that session or the tenant differs, and never signs in or switches tenants automatically. Every target must exist and belong to that tenant. The selected CLI subscription does **not** restrict the underlying grants: targets come only from the parameters.

## Usage

Run from PowerShell in this repository. Replace all placeholders. For `All`/`Azure`, supply **exactly one** selector: `ManagementGroupId`, `SubscriptionId`, or `Scope`. Each accepts an array. `Graph` accepts none of these selectors.

Preview all permissions at a management group (use the group's **ID/name**, not its display name):

```powershell
.\ReconAgent-Permissions.ps1 -TenantId "<tenant-guid>" -AgentId "<agent-object-guid>" `
    -ManagementGroupId "<management-group-id>" -WhatIf
```

Grant both sets at that management group (omit `-Confirm:$false` to confirm each write):

```powershell
.\ReconAgent-Permissions.ps1 -TenantId "<tenant-guid>" -AgentId "<agent-object-guid>" `
    -Permissions All -ManagementGroupId "<management-group-id>" -Confirm:$false
```

Azure-only, across multiple subscriptions:

```powershell
.\ReconAgent-Permissions.ps1 -TenantId "<tenant-guid>" -AgentId "<agent-object-guid>" `
    -Permissions Azure -SubscriptionId "<subscription-guid-1>", "<subscription-guid-2>"
```

Azure-only, across explicit resource groups, without ambiguous subscription/RG pairing:

```powershell
.\ReconAgent-Permissions.ps1 -TenantId "<tenant-guid>" -AgentId "<agent-object-guid>" `
    -Permissions Azure -Scope `
        "/subscriptions/<subscription-guid-1>/resourceGroups/<resource-group-name-1>", `
        "/subscriptions/<subscription-guid-2>/resourceGroups/<resource-group-name-2>"
```

`Scope` can also mix these fully qualified target forms in one array:

```text
/providers/Microsoft.Management/managementGroups/<management-group-id>
/subscriptions/<subscription-guid>
/subscriptions/<subscription-guid>/resourceGroups/<resource-group-name>
```

Individual resource IDs, tenant-root scopes, and conflicting selectors are rejected. An RG target is **never** expanded to its subscription.

Graph-only, with no Azure scope (a different administrator can run this separately):

```powershell
.\ReconAgent-Permissions.ps1 -TenantId "<tenant-guid>" -AgentId "<agent-object-guid>" -Permissions Graph
```

`-WhatIf` performs read-only preflight/existing-assignment checks and previews missing writes; it does not request a write token or grant permissions. Confirmation declines also skip writes, and skipped grants are not reported as verified. No changes are rolled back automatically.

## What access is granted?

### Azure RBAC

All four built-in roles are granted at **each exact target**:

| Role | Access summary |
| --- | --- |
| Reader | Azure resource/control-plane information; not blanket data-plane access. |
| Key Vault Reader | Metadata for RBAC-enabled vaults, keys, certificates, and secrets; not secret values or private key material. Does not enable vault RBAC or override access-policy authorization. |
| Log Analytics Reader | Workspace/log read access; logs may contain sensitive operational or personal data. |
| Security Reader | Read security configuration, posture, alerts, and related security information. |

Azure RBAC inherits down the hierarchy: **management group -> descendant management groups/subscriptions -> resource groups -> resources**. Management-group grants apply to current and future descendants while they remain beneath that group; subscription grants apply to current/future RGs and resources in that subscription; RG grants apply only within that RG and its current/future resources. None of these scopes limits Microsoft Graph application permissions. Moving a subscription/resource changes inherited access, and authorization restrictions still apply.

### Microsoft Graph (always tenant-wide)

| Application permission | App-role ID | Reads |
| --- | --- | --- |
| User.Read.All | `df021288-bdef-4463-88db-98f22de89214` | User profiles/properties. |
| Organization.Read.All | `498476ce-e0fe-48b0-b801-37ba7e2685c6` | Organization information. |
| GroupMember.Read.All | `98830695-27a2-44f7-8c18-0c3ebc9698f6` | Group memberships/basic group information. |
| Application.Read.All | `9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30` | Applications and service principals. |
| DelegatedPermissionGrant.Read.All | `81b4724a-58aa-41c1-8a55-84ef97466587` | Delegated permission grants. |
| Policy.Read.All | `246dd0d5-5bd0-4def-940b-0421030a5b68` | Directory policies. |
| RoleManagement.Read.Directory | `483bed4a-2ad3-4361-a73b-c83ccdbdc53c` | Directory role definitions and assignments. |
| AuditLog.Read.All | `b0afded3-3588-46d8-8b3d-9842eff778da` | Directory audit/sign-in logs. |

These are application-role assignments/admin consent, not delegated user scopes. They are **not limited** to an Azure management group, subscription, resource group, or the subscription selected in a Recon session.

## Safety and verification

The helper validates all requested scopes and the agent identity before any writes. It resolves the tenant's Microsoft Graph resource service principal and validates each expected permission's name, ID, enabled state, and `Application` member type before granting Graph permissions. Graph assignment reads follow pagination.

Existing matching Graph grants and **unconditional, exact-scope** Azure grants are skipped. Ancestor grants are not treated as exact-scope assignments; selecting overlapping scopes can intentionally create redundant grants. Conditional Azure grants are not assumed to provide full read access. The helper adds only the listed grants; it does not remove other access or change existing assignments.

Each permission/scope gets a result. CLI failures, assignment failures, and unverifiable grants are reported; incomplete work throws a terminating error (nonzero when run with `pwsh -File`). Successful writes and preexisting grants are re-read from persisted assignments, with up to three reads/two-second waits for propagation. Longer propagation may require a rerun. Reruns skip persisted grants. An error after some writes leaves those writes in place. Scope/identity/Graph-definition preflight failures terminate before assignment; assignment read/write failures are reported while other selected scopes/permissions continue.

Tokens are held only in memory for Graph POST requests and are not intentionally printed. Do not enable HTTP debugging, verbose request tracing, or unsafe session logging around privileged operations.

**Validation boundary:** repository checks are offline parsing/mocked tests, not live permission changes. The implementation starting point had its assignments checked separately; no Recon playbook run is claimed. Verify actual inherited permission use, collection coverage, and playbook results in a live Recon session before relying on them.

## Offline checks

No Pester or other test packages are required. Tests replace `az`, Graph writes, and propagation sleeps with mocks; they do not call Azure.

```powershell
pwsh -NoProfile -File .\tests\ReconAgent-Permissions.Tests.ps1
```

## Attribution and licensing

Based on the permission list and setup approach published in [Microsoft's Recon Agent setup documentation](https://learn.microsoft.com/en-us/security/agentic-security/recon-agent-setup), adapted for explicit Azure scopes, repeat-safe execution, and verification. Microsoft Perception and Microsoft Graph are Microsoft product names. This is a community helper, not an official Microsoft distribution or a support commitment.

No license for Microsoft's original script is assumed or granted here. This repository does not include a repository-wide license grant; public visibility alone is not a license. Consult the source's applicable terms before redistributing source-derived material.
