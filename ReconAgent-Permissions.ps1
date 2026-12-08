#requires -Version 7.2
<#
.SYNOPSIS
Grants Microsoft Perception Recon Graph permissions and explicitly scoped Azure RBAC.
.DESCRIPTION
Unofficial adaptation of Microsoft's Recon Agent setup guidance:
https://learn.microsoft.com/en-us/security/agentic-security/recon-agent-setup
Requires an existing Azure CLI login in TenantId. Does not sign in automatically.
.PARAMETER AgentId
The Recon identity's Entra object/principal ID, not its application/client ID.
.PARAMETER ManagementGroupId
One or more management group IDs (names, not display names).
.PARAMETER SubscriptionId
One or more subscription GUIDs.
.PARAMETER Scope
One or more fully qualified management-group, subscription, or resource-group IDs.
For All/Azure, supply exactly one of ManagementGroupId, SubscriptionId, or Scope.
For Graph, omit all three. Graph application permissions are always tenant-wide.
.EXAMPLE
.\ReconAgent-Permissions.ps1 -TenantId <tenant-guid> -AgentId <object-guid> -Scope /subscriptions/<subscription-guid> -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [ValidateScript({ [guid]$_ -ne [guid]::Empty })]
    [string]$TenantId,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [ValidateScript({ [guid]$_ -ne [guid]::Empty })]
    [string]$AgentId,

    [ValidateSet('All', 'Azure', 'Graph')]
    [string]$Permissions = 'All',

    [ValidateNotNullOrEmpty()]
    [ValidatePattern('^[a-zA-Z0-9_().-]{1,90}$')]
    [string[]]$ManagementGroupId,

    [ValidateNotNullOrEmpty()]
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [ValidateScript({ [guid]$_ -ne [guid]::Empty })]
    [string[]]$SubscriptionId,

    [ValidateNotNullOrEmpty()]
    [string[]]$Scope
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

function Invoke-AzJson {
    param([string[]]$Arguments)

    $output = & az @Arguments --only-show-errors --output json 2>&1
    if ($LASTEXITCODE -ne 0) {
        # Never include token command output in diagnostics.
        if ($Arguments -contains 'get-access-token') {
            throw "Azure CLI token acquisition failed (exit $LASTEXITCODE). Check your tenant login."
        }
        throw "Azure CLI failed (exit $LASTEXITCODE): $($output -join [Environment]::NewLine)"
    }
    if ($output) {
        try {
            ($output -join [Environment]::NewLine) | ConvertFrom-Json
        }
        catch {
            if ($Arguments -contains 'get-access-token') {
                throw 'Azure CLI returned an invalid token response. Check your tenant login.'
            }
            throw
        }
    }
}

function Get-GraphAssignments {
    $url = "https://graph.microsoft.com/v1.0/servicePrincipals/$AgentId/appRoleAssignments"
    $visited = @{}
    while ($url) {
        if ($url -notlike 'https://graph.microsoft.com/v1.0/*' -or $visited.ContainsKey($url)) {
            throw 'Invalid or repeated Graph pagination URL.'
        }
        $visited[$url] = $true
        $page = Invoke-AzJson -Arguments @('rest', '--method', 'GET', '--url', $url)
        if ($null -eq $page.value) {
            throw 'Graph assignments response is missing its value collection.'
        }
        $page.value | Write-Output
        $url = $page.'@odata.nextLink'
    }
}

function Get-AzureAssignments {
    param([string]$TargetScope)
    Invoke-AzJson -Arguments @(
        'role', 'assignment', 'list', '--assignee-object-id', $AgentId,
        '--scope', $TargetScope, '--fill-principal-name', 'false',
        '--fill-role-definition-name', 'false'
    )
}

function Test-Assignment {
    param([object[]]$Assignments, [string]$Set, [string]$RoleId, [string]$TargetScope)
    return @($Assignments | Where-Object {
        if ($Set -eq 'Graph') {
            $_.principalId -eq $AgentId -and $_.resourceId -eq $graphSp.id -and $_.appRoleId -eq $RoleId
        }
        else {
            $_.principalId -eq $AgentId -and $_.scope -eq $TargetScope -and
                ($_.roleDefinitionId -split '/')[-1] -eq $RoleId -and
                -not $_.condition
        }
    }).Count -gt 0
}

$selectors = @('ManagementGroupId', 'SubscriptionId', 'Scope' |
    Where-Object { $PSBoundParameters.ContainsKey($_) })
if ($Permissions -eq 'Graph') {
    if ($selectors.Count) {
        throw 'Graph-only does not accept Azure scope selectors. Omit ManagementGroupId, SubscriptionId, and Scope.'
    }
}
elseif ($selectors.Count -ne 1) {
    throw 'All/Azure requires exactly one of ManagementGroupId, SubscriptionId, or Scope.'
}

$requestedScopes = @(
    foreach ($id in $ManagementGroupId) { "/providers/Microsoft.Management/managementGroups/$id" }
    foreach ($id in $SubscriptionId) { "/subscriptions/$id" }
    foreach ($id in $Scope) { $id.TrimEnd('/') }
) | Sort-Object -Unique

$guidPattern = '[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'
$targets = @(
    foreach ($id in $requestedScopes) {
        if ($id -match '^/providers/Microsoft\.Management/managementGroups/(?<group>[a-zA-Z0-9_().-]{1,90})$') {
            [pscustomobject]@{ Scope = $id; Kind = 'ManagementGroup'; Name = $Matches.group; Subscription = '' }
        }
        elseif ($id -match "^/subscriptions/(?<subscription>$guidPattern)(/resourceGroups/(?<group>[\p{L}\p{N}_().-]{1,90}))?$") {
            $subscription = $Matches.subscription
            $groupName = $Matches.group
            if ([guid]$subscription -eq [guid]::Empty -or $groupName -like '*.') {
                throw "Invalid Azure scope: $id"
            }
            $kind = if ($groupName) { 'ResourceGroup' } else { 'Subscription' }
            [pscustomobject]@{ Scope = $id; Kind = $kind; Name = $groupName; Subscription = $subscription }
        }
        else {
            throw "Invalid Azure scope: $id. Only fully qualified management-group, subscription, or resource-group IDs are accepted."
        }
    }
)

if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    throw 'Azure CLI is required but az was not found.'
}
$account = Invoke-AzJson -Arguments @('account', 'show')
if ($account.tenantId -ne $TenantId) {
    throw "Azure CLI must already be signed in to tenant $TenantId. Run az login --tenant <tenant-id> --allow-no-subscriptions."
}

# Resolve every target before making any changes. A selected CLI subscription is not a scope boundary.
foreach ($target in $targets) {
    if ($target.Kind -eq 'ManagementGroup') {
        $group = Invoke-AzJson -Arguments @('account', 'management-group', 'show', '--name', $target.Name, '--no-register')
        if ($group.tenantId -ne $TenantId -or $group.id -ne $target.Scope) {
            throw "Management group does not match the requested tenant/scope: $($target.Scope)"
        }
    }
    else {
        $subscription = Invoke-AzJson -Arguments @('account', 'show', '--subscription', $target.Subscription)
        if ($subscription.tenantId -ne $TenantId -or $subscription.id -ne $target.Subscription) {
            throw "Subscription does not match the requested tenant/ID: $($target.Scope)"
        }
        if ($target.Kind -eq 'ResourceGroup') {
            $group = Invoke-AzJson -Arguments @(
                'group', 'show', '--subscription', $target.Subscription, '--name', $target.Name
            )
            if ($group.id -ne $target.Scope) {
                throw "Resource group does not match the requested scope: $($target.Scope)"
            }
        }
    }
}
$agent = Invoke-AzJson -Arguments @(
    'rest', '--method', 'GET', '--url', "https://graph.microsoft.com/v1.0/servicePrincipals/$AgentId"
)
if ($agent.id -ne $AgentId) {
    throw 'Agent identity could not be resolved by object/principal ID in the requested tenant.'
}
# Agent identities can have servicePrincipalType ServiceIdentity, not Application.
Write-Host "Tenant: $TenantId"
Write-Host "Agent: $($agent.displayName) ($AgentId)"

$graphRoles = [ordered]@{
    'df021288-bdef-4463-88db-98f22de89214' = 'User.Read.All'
    '498476ce-e0fe-48b0-b801-37ba7e2685c6' = 'Organization.Read.All'
    '98830695-27a2-44f7-8c18-0c3ebc9698f6' = 'GroupMember.Read.All'
    '9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30' = 'Application.Read.All'
    '81b4724a-58aa-41c1-8a55-84ef97466587' = 'DelegatedPermissionGrant.Read.All'
    '246dd0d5-5bd0-4def-940b-0421030a5b68' = 'Policy.Read.All'
    '483bed4a-2ad3-4361-a73b-c83ccdbdc53c' = 'RoleManagement.Read.Directory'
    'b0afded3-3588-46d8-8b3d-9842eff778da' = 'AuditLog.Read.All'
}
$azureRoles = [ordered]@{
    'acdd72a7-3385-48ef-bd42-f606fba81ae7' = 'Reader'
    '21090545-7ca7-4776-b22c-e363652d74d2' = 'Key Vault Reader'
    '73c42c96-874c-492b-b04d-ab87d138a893' = 'Log Analytics Reader'
    '39bc4728-0917-49c7-9d2c-d95423bc2eb4' = 'Security Reader'
}
$work = [System.Collections.Generic.List[object]]::new()
if ($Permissions -in @('All', 'Graph')) {
    $graphSp = Invoke-AzJson -Arguments @('ad', 'sp', 'show', '--id', '00000003-0000-0000-c000-000000000000')
    if (-not $graphSp.id -or $graphSp.appId -ne '00000003-0000-0000-c000-000000000000') {
        throw 'Microsoft Graph resource service principal could not be resolved in this tenant.'
    }
    foreach ($roleId in $graphRoles.Keys) {
        $definition = @($graphSp.appRoles | Where-Object {
            $_.id -eq $roleId -and $_.value -eq $graphRoles[$roleId] -and
                $_.isEnabled -and $_.allowedMemberTypes -contains 'Application'
        })
        if ($definition.Count -ne 1) {
            throw "Cannot validate Graph APPLICATION permission $($graphRoles[$roleId])."
        }
    }
    $work.Add([pscustomobject]@{ Set = 'Graph'; Scope = 'Tenant-wide'; Roles = $graphRoles })
}
foreach ($target in $targets) {
    $work.Add([pscustomobject]@{ Set = 'Azure'; Scope = $target.Scope; Roles = $azureRoles })
}

$results = [System.Collections.Generic.List[object]]::new()
$headers = $null
$token = $null
try {
    foreach ($item in $work) {
        $currentResults = [System.Collections.Generic.List[object]]::new()
        try {
            $existing = if ($item.Set -eq 'Graph') { @(Get-GraphAssignments) } else { @(Get-AzureAssignments $item.Scope) }
        }
        catch {
            foreach ($roleId in $item.Roles.Keys) {
                $results.Add([pscustomobject]@{
                    Set = $item.Set; Scope = $item.Scope; Role = $item.Roles[$roleId]
                    Status = 'Failed'; Details = "Cannot read existing assignments: $($_.Exception.Message)"
                })
            }
            continue
        }
        foreach ($roleId in $item.Roles.Keys) {
            $role = $item.Roles[$roleId]
            $result = [pscustomobject]@{
                Set = $item.Set; Scope = $item.Scope; Role = $role; RoleId = $roleId
                Status = 'Already assigned'; Details = ''
            }
            try {
                if (-not (Test-Assignment $existing $item.Set $roleId $item.Scope)) {
                    $result.Status = 'Not changed'
                    if ($PSCmdlet.ShouldProcess("$AgentId at $($item.Scope)", "Grant $($item.Set) $role")) {
                        if ($item.Set -eq 'Graph') {
                            if (-not $headers) {
                                $token = Invoke-AzJson -Arguments @(
                                    'account', 'get-access-token', '--tenant', $TenantId, '--resource-type', 'ms-graph'
                                )
                                if (-not $token.accessToken) { throw 'Microsoft Graph access token is missing.' }
                                $headers = @{ Authorization = "Bearer $($token.accessToken)" }
                            }
                            $body = @{
                                principalId = $AgentId; resourceId = $graphSp.id; appRoleId = $roleId
                            } | ConvertTo-Json -Compress
                            Invoke-RestMethod -Method Post `
                                -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$AgentId/appRoleAssignments" `
                                -Headers $headers -ContentType 'application/json' -Body $body | Out-Null
                        }
                        else {
                            # CLI resolves names at this scope; bare role GUIDs use its selected subscription.
                            Invoke-AzJson -Arguments @(
                                'role', 'assignment', 'create', '--assignee-object-id', $AgentId,
                                '--assignee-principal-type', 'ServicePrincipal',
                                '--role', $role, '--scope', $item.Scope
                            ) | Out-Null
                        }
                        $result.Status = 'Assigned'
                    }
                }
            }
            catch {
                $result.Status = 'Failed'
                $result.Details = $_.Exception.Message
            }
            $results.Add($result)
            $currentResults.Add($result)
        }

        # Re-read persisted state; a successful write response alone is not verification.
        $toVerify = @($currentResults | Where-Object Status -in @('Assigned', 'Already assigned'))
        if ($toVerify.Count) {
            try {
                for ($attempt = 1; $attempt -le 3; $attempt++) {
                    $persisted = if ($item.Set -eq 'Graph') { @(Get-GraphAssignments) } else { @(Get-AzureAssignments $item.Scope) }
                    $missing = @($toVerify | Where-Object {
                        -not (Test-Assignment $persisted $item.Set $_.RoleId $item.Scope)
                    })
                    if (-not $missing.Count -or $attempt -eq 3) { break }
                    Start-Sleep -Seconds 2
                }
                foreach ($result in $missing) {
                    $result.Status = 'Failed'
                    $result.Details = 'Assignment not found during persisted-state verification; allow propagation and rerun.'
                }
            }
            catch {
                foreach ($result in $toVerify) {
                    $result.Status = 'Failed'
                    $result.Details = "Verification failed: $($_.Exception.Message)"
                }
            }
        }
    }
}
finally {
    $headers = $null
    $token = $null
}

$results | Format-Table Set, Role, Scope, Status -AutoSize -Wrap | Out-Host
foreach ($failure in @($results | Where-Object Status -eq 'Failed')) {
    Write-Host "FAILED [$($failure.Set)] $($failure.Role) at $($failure.Scope): $($failure.Details)"
}
if (@($results | Where-Object Status -eq 'Failed').Count) {
    throw 'One or more permission assignments failed or could not be verified. Review the per-permission results and rerun.'
}
if (@($results | Where-Object Status -eq 'Not changed').Count) {
    Write-Host 'Completed selected permission checks. Skipped writes were not granted or verified; this is not confirmation of complete permissions.'
}
else {
    Write-Host 'Verified all selected permissions at the specified scopes. Recon collection/playbook behavior has not been validated.'
}
