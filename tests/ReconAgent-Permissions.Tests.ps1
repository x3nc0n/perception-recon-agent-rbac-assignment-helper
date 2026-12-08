#requires -Version 7.2
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '..\ReconAgent-Permissions.ps1'
$parseTokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
    $scriptPath, [ref]$parseTokens, [ref]$parseErrors
)
if ($parseErrors.Count) { throw ($parseErrors.Message -join "`n") }

$testTenantId = '11111111-1111-4111-8111-111111111111'
$testAgentId = '22222222-2222-4222-8222-222222222222'
$testGraphId = '33333333-3333-4333-8333-333333333333'
$sub = '44444444-4444-4444-8444-444444444444'
$otherSub = '55555555-5555-4555-8555-555555555555'
$mgScope = '/providers/Microsoft.Management/managementGroups/example-production'
$subScope = "/subscriptions/$sub"
$rgScope = "$subScope/resourceGroups/example-rg"
$roleNames = @(
    'User.Read.All', 'Organization.Read.All', 'GroupMember.Read.All', 'Application.Read.All',
    'DelegatedPermissionGrant.Read.All', 'Policy.Read.All', 'RoleManagement.Read.Directory', 'AuditLog.Read.All'
)
$roleIds = @(
    'df021288-bdef-4463-88db-98f22de89214', '498476ce-e0fe-48b0-b801-37ba7e2685c6',
    '98830695-27a2-44f7-8c18-0c3ebc9698f6', '9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30',
    '81b4724a-58aa-41c1-8a55-84ef97466587', '246dd0d5-5bd0-4def-940b-0421030a5b68',
    '483bed4a-2ad3-4361-a73b-c83ccdbdc53c', 'b0afded3-3588-46d8-8b3d-9842eff778da'
)
$azureRoleIdsByName = @{
    'Reader' = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
    'Key Vault Reader' = '21090545-7ca7-4776-b22c-e363652d74d2'
    'Log Analytics Reader' = '73c42c96-874c-492b-b04d-ab87d138a893'
    'Security Reader' = '39bc4728-0917-49c7-9d2c-d95423bc2eb4'
}

function Assert($Condition, [string]$Message) {
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

function Reset-Mocks {
    $global:fixture = @{
        Calls = [System.Collections.Generic.List[object]]::new()
        Posts = [System.Collections.Generic.List[object]]::new()
        GraphAssignments = [System.Collections.Generic.List[object]]::new()
        AzureAssignments = [System.Collections.Generic.List[object]]::new()
        Tenant = $testTenantId; TargetTenant = $testTenantId
        FailAzureRole = ''; FailGraphRole = ''; LoseAzureWrites = $false
        InvalidGraphRole = $false; FailToken = $false; MalformedToken = $false; MissingGroup = $false
        GraphPages = 0; Sleeps = 0
    }
}

# All external entry points are replaced; an unexpected command fails closed.
function global:az {
    $a = @($args)
    $global:LASTEXITCODE = 0
    $fixture.Calls.Add($a)
    $command = $a[0..([Math]::Min(2, $a.Count - 1))] -join ' '
    $response = $null
    switch -Wildcard ($command) {
        'account show*' {
            $id = if ($a -contains '--subscription') { $a[$a.IndexOf('--subscription') + 1] } else { $sub }
            $tid = if ($a -contains '--subscription') { $fixture.TargetTenant } else { $fixture.Tenant }
            $response = @{ id = $id; tenantId = $tid }
        }
        'account management-group show' {
            $name = $a[$a.IndexOf('--name') + 1]
            $response = @{ id = "/providers/Microsoft.Management/managementGroups/$name"; tenantId = $fixture.TargetTenant }
        }
        'group show*' {
            if ($fixture.MissingGroup) {
                $global:LASTEXITCODE = 3
                return 'Mock ResourceGroupNotFound'
            }
            $id = $a[$a.IndexOf('--subscription') + 1]
            $name = $a[$a.IndexOf('--name') + 1]
            $response = @{ id = "/subscriptions/$id/resourceGroups/$name" }
        }
        'ad sp show' {
            $definitions = @(
                for ($i = 0; $i -lt $roleIds.Count; $i++) {
                    @{
                        id = $roleIds[$i]; value = $roleNames[$i]
                        isEnabled = -not ($fixture.InvalidGraphRole -and $i -eq 0)
                        allowedMemberTypes = @('Application')
                    }
                }
            )
            $response = @{ id = $testGraphId; appId = '00000003-0000-0000-c000-000000000000'; appRoles = $definitions }
        }
        'account get-access-token*' {
            if ($fixture.MalformedToken) { return 'SENSITIVE-MOCK-TOKEN-MUST-NOT-BE-PRINTED' }
            if ($fixture.FailToken) {
                $global:LASTEXITCODE = 42
                return 'SENSITIVE-MOCK-TOKEN-MUST-NOT-BE-PRINTED'
            }
            $response = @{ accessToken = 'offline-test-token' }
        }
        'rest --method GET' {
            $url = $a[$a.IndexOf('--url') + 1]
            if ($url -like '*/appRoleAssignments*') {
                $fixture.GraphPages++
                if ($url -like '*skiptoken*') {
                    $response = @{ value = @($fixture.GraphAssignments | Select-Object -Skip 4) }
                }
                else {
                    $response = @{ value = @($fixture.GraphAssignments | Select-Object -First 4) }
                    if ($fixture.GraphAssignments.Count -gt 4) {
                        $response['@odata.nextLink'] = "https://graph.microsoft.com/v1.0/servicePrincipals/$testAgentId/appRoleAssignments?`$skiptoken=next"
                    }
                }
            }
            elseif ($url -eq "https://graph.microsoft.com/v1.0/servicePrincipals/$testAgentId") {
                $response = @{ id = $testAgentId; displayName = 'Synthetic Recon'; servicePrincipalType = 'ServiceIdentity'; '@odata.type' = '#microsoft.graph.agentIdentity' }
            }
            else { throw "Unexpected Graph URL: $url" }
        }
        'role assignment list' {
            $target = $a[$a.IndexOf('--scope') + 1]
            $response = @($fixture.AzureAssignments | Where-Object { $_.scope -eq $target -or $_.scope -eq '/ancestor' })
        }
        'role assignment create' {
            $id = $azureRoleIdsByName[$a[$a.IndexOf('--role') + 1]]
            Assert ($null -ne $id) 'scope-local built-in role name resolution, not selected-subscription bare GUID resolution'
            $target = $a[$a.IndexOf('--scope') + 1]
            if ($id -eq $fixture.FailAzureRole) {
                $global:LASTEXITCODE = 17
                return 'Mock AuthorizationFailed'
            }
            $response = @{
                principalId = $testAgentId; scope = $target
                roleDefinitionId = "$subScope/providers/Microsoft.Authorization/roleDefinitions/$id"
            }
            if (-not $fixture.LoseAzureWrites) { $fixture.AzureAssignments.Add($response) }
        }
        default { throw "Unexpected Azure CLI command: $($a -join ' ')" }
    }
    ConvertTo-Json -InputObject $response -Depth 12 -Compress
}

function global:Invoke-RestMethod {
    param($Method, $Uri, $Headers, $ContentType, $Body)
    Assert ($Method -eq 'Post' -and $Uri -eq "https://graph.microsoft.com/v1.0/servicePrincipals/$testAgentId/appRoleAssignments") 'only expected Graph POST endpoint'
    $assignment = $Body | ConvertFrom-Json
    Assert ($assignment.principalId -eq $testAgentId -and $assignment.resourceId -eq $testGraphId) 'tenant Graph object and agent principal in POST'
    $fixture.Posts.Add($assignment)
    if ($assignment.appRoleId -eq $fixture.FailGraphRole) { throw 'Mock Graph grant denied' }
    $fixture.GraphAssignments.Add($assignment)
}

function global:Start-Sleep { param($Seconds) $fixture.Sleeps++ }

function Run-Helper {
    param([hashtable]$Options = @{}, [string]$ExpectedError)
    $parameters = @{ TenantId = $testTenantId; AgentId = $testAgentId; Confirm = $false }
    foreach ($key in $Options.Keys) { $parameters[$key] = $Options[$key] }
    $output = [System.Collections.Generic.List[string]]::new()
    $caught = $null
    try { & $scriptPath @parameters 6>&1 | ForEach-Object { $output.Add([string]$_) } }
    catch { $caught = $_; $output.Add($_.Exception.Message) }
    $script:lastOutput = $output -join "`n"
    if ($ExpectedError) {
        Assert ($caught -and $caught.Exception.Message -like "*$ExpectedError*") "expected error '$ExpectedError', got '$caught'"
    }
    elseif ($caught) { throw "Unexpected helper failure:`n$lastOutput" }
}

function Test-Case([string]$Name, [scriptblock]$Test) {
    Reset-Mocks
    & $Test
    Write-Host "PASS $Name"
    $script:passed++
}

$passed = 0
try {
    Test-Case 'All at MG, persisted verification, paginated repeat-safe rerun' {
        Run-Helper @{ ManagementGroupId = 'example-production' }
        Assert ($fixture.Posts.Count -eq 8 -and $fixture.AzureAssignments.Count -eq 4) 'all twelve grants'
        Assert (@($fixture.AzureAssignments | Where-Object scope -ne $mgScope).Count -eq 0) 'exact MG scope'
        Assert (@($fixture.Calls | Where-Object { ($_ -join ' ') -like 'account management-group show*' -and $_ -notcontains '--no-register' }).Count -eq 0) 'MG lookup cannot register providers'
        $count = $fixture.Calls.Count
        Run-Helper @{ ManagementGroupId = 'example-production' }
        Assert ($fixture.Posts.Count -eq 8 -and $fixture.AzureAssignments.Count -eq 4) 'no duplicate grants'
        Assert ($fixture.GraphPages -ge 7) 'pagination on initial verification and rerun'
        Assert (@($fixture.Calls | Select-Object -Skip $count | Where-Object { ($_ -join ' ') -like 'role assignment create*' }).Count -eq 0) 'no second Azure create'
    }
    Test-Case 'Graph only permits omitted MG and accepts ServiceIdentity' {
        Run-Helper @{ Permissions = 'Graph' }
        Assert ($fixture.GraphAssignments.Count -eq 8 -and $fixture.AzureAssignments.Count -eq 0) 'only Graph grants'
        Assert (@($fixture.Calls | Where-Object { ($_ -join ' ') -like '*management-group*' }).Count -eq 0) 'no MG read'
    }
    Test-Case 'Graph grants to another resource or principal do not satisfy requirements' {
        foreach ($id in $roleIds) {
            $fixture.GraphAssignments.Add(@{ principalId = $testAgentId; resourceId = $otherSub; appRoleId = $id })
            $fixture.GraphAssignments.Add(@{ principalId = $otherSub; resourceId = $testGraphId; appRoleId = $id })
        }
        Run-Helper @{ Permissions = 'Graph' }
        Assert ($fixture.Posts.Count -eq 8) 'all missing exact Graph grants created'
    }
    Test-Case 'Explicit mixed MG/subscription/RG scopes, deduplication and no RG expansion' {
        Run-Helper @{ Permissions = 'Azure'; Scope = @($mgScope, $subScope, $rgScope, "$rgScope/") }
        Assert ($fixture.AzureAssignments.Count -eq 12) 'four per unique target'
        foreach ($scopeId in @($mgScope, $subScope, $rgScope)) {
            Assert (@($fixture.AzureAssignments | Where-Object scope -eq $scopeId).Count -eq 4) "exact target $scopeId"
        }
        Assert ($fixture.Posts.Count -eq 0) 'Azure only'
    }
    Test-Case 'Multiple subscription IDs' {
        Run-Helper @{ Permissions = 'Azure'; SubscriptionId = @($sub, $otherSub) }
        Assert ($fixture.AzureAssignments.Count -eq 8) 'both subscriptions assigned'
        Assert (@($fixture.AzureAssignments | Where-Object scope -eq "/subscriptions/$otherSub").Count -eq 4) 'second subscription'
    }
    Test-Case 'RG-only never expands to subscription' {
        Run-Helper @{ Permissions = 'Azure'; Scope = @($rgScope) }
        Assert ($fixture.AzureAssignments.Count -eq 4) 'four RG grants'
        Assert (@($fixture.AzureAssignments | Where-Object scope -ne $rgScope).Count -eq 0) 'only RG'
    }
    Test-Case 'Ancestor and conditional Azure assignments do not satisfy exact unconditional grants' {
        $readerId = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
        $fixture.AzureAssignments.Add(@{ principalId = $testAgentId; scope = '/ancestor'; roleDefinitionId = "$subScope/providers/Microsoft.Authorization/roleDefinitions/$readerId" })
        $fixture.AzureAssignments.Add(@{ principalId = $testAgentId; scope = $rgScope; roleDefinitionId = "$subScope/providers/Microsoft.Authorization/roleDefinitions/$readerId"; condition = 'synthetic condition' })
        Run-Helper @{ Permissions = 'Azure'; Scope = $rgScope }
        Assert (@($fixture.Calls | Where-Object { ($_ -join ' ') -like 'role assignment create*' }).Count -eq 4) 'no false-positive skips'
    }
    Test-Case 'WhatIf performs no writes or token acquisition for All' {
        Run-Helper @{ ManagementGroupId = 'example-production'; WhatIf = $true }
        Assert ($fixture.Posts.Count -eq 0 -and $fixture.AzureAssignments.Count -eq 0) 'no writes'
        Assert (@($fixture.Calls | Where-Object { ($_ -join ' ') -like '*get-access-token*' }).Count -eq 0) 'no write token'
        Assert ($lastOutput -like '*not confirmation of complete permissions*') 'does not claim full verification'
    }
    Test-Case 'Invalid/conflicting selectors and malformed scope rejected before CLI' {
        Run-Helper @{} 'exactly one'
        Run-Helper @{ ManagementGroupId = 'example-production'; SubscriptionId = $sub } 'exactly one'
        Run-Helper @{ Permissions = 'Graph'; Scope = $rgScope } 'Graph-only'
        Run-Helper @{ Scope = "$rgScope/providers/Microsoft.Compute/virtualMachines/example" } 'Invalid Azure scope'
        Run-Helper @{ Scope = '/subscriptions/00000000-0000-0000-0000-000000000000' } 'Invalid Azure scope'
        Run-Helper @{ AgentId = 'not-an-object-guid'; Permissions = 'Graph' } 'Cannot validate argument'
        Assert ($fixture.Calls.Count -eq 0) 'no CLI on invalid arguments'
    }
    Test-Case 'Wrong current tenant rejected before writes' {
        $fixture.Tenant = $otherSub
        Run-Helper @{ Permissions = 'Graph' } 'already be signed in'
        Assert ($fixture.Posts.Count -eq 0) 'no Graph writes'
    }
    Test-Case 'Cross-tenant MG rejected' {
        $fixture.TargetTenant = $otherSub
        Run-Helper @{ ManagementGroupId = 'example-production' } 'Management group does not match'
        Assert ($fixture.Posts.Count -eq 0 -and $fixture.AzureAssignments.Count -eq 0) 'no writes'
    }
    Test-Case 'Cross-tenant subscription/RG rejected' {
        $fixture.TargetTenant = $otherSub
        Run-Helper @{ Scope = $rgScope } 'Subscription does not match'
        Assert ($fixture.Posts.Count -eq 0 -and $fixture.AzureAssignments.Count -eq 0) 'no writes'
    }
    Test-Case 'Nonexistent RG and native CLI exit code' {
        $fixture.MissingGroup = $true
        Run-Helper @{ Scope = $rgScope } 'Mock ResourceGroupNotFound'
        Assert ($fixture.Posts.Count -eq 0 -and $fixture.AzureAssignments.Count -eq 0) 'preflight prevents writes'
    }
    Test-Case 'Disabled Graph application role rejected before all writes' {
        $fixture.InvalidGraphRole = $true
        Run-Helper @{ Scope = $subScope } 'Cannot validate Graph APPLICATION permission User.Read.All'
        Assert ($fixture.Posts.Count -eq 0 -and $fixture.AzureAssignments.Count -eq 0) 'no writes'
    }
    Test-Case 'Graph grant failure reports permission and continues remaining grants' {
        $fixture.FailGraphRole = $roleIds[0]
        Run-Helper @{ Permissions = 'Graph' } 'One or more permission assignments failed'
        Assert ($fixture.GraphAssignments.Count -eq 7) 'remaining grants attempted'
        Assert ($lastOutput.Contains('FAILED [Graph] User.Read.All at Tenant-wide: Mock Graph grant denied')) 'role-specific failure'
    }
    Test-Case 'Azure native failure is not mistaken for success' {
        $fixture.FailAzureRole = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
        Run-Helper @{ Permissions = 'Azure'; Scope = $rgScope } 'One or more permission assignments failed'
        Assert ($fixture.AzureAssignments.Count -eq 3) 'other Azure grants attempted'
        Assert ($lastOutput.Contains("FAILED [Azure] Reader at ${rgScope}: Azure CLI failed (exit 17): Mock AuthorizationFailed")) 'scope-specific native failure'
    }
    Test-Case 'Successful create response without persisted assignment fails verification' {
        $fixture.LoseAzureWrites = $true
        Run-Helper @{ Permissions = 'Azure'; Scope = $subScope } 'One or more permission assignments failed'
        Assert ($fixture.Sleeps -eq 2) 'bounded propagation retry'
        Assert ($lastOutput -like '*Assignment not found during persisted-state verification*') 'missing persistence reported'
    }
    Test-Case 'Token acquisition errors do not disclose captured output' {
        $fixture.FailToken = $true
        Run-Helper @{ Permissions = 'Graph' } 'One or more permission assignments failed'
        Assert (-not $lastOutput.Contains('SENSITIVE-MOCK-TOKEN-MUST-NOT-BE-PRINTED')) 'token command output redacted'
        Assert ($lastOutput -like '*token acquisition failed*') 'token error explicit'
    }
    Test-Case 'Malformed successful token response is also redacted' {
        $fixture.MalformedToken = $true
        Run-Helper @{ Permissions = 'Graph' } 'One or more permission assignments failed'
        Assert (-not $lastOutput.Contains('SENSITIVE-MOCK-TOKEN-MUST-NOT-BE-PRINTED')) 'parse error cannot disclose token output'
        Assert ($lastOutput -like '*invalid token response*') 'malformed token error explicit'
    }
    Write-Host "Passed $passed offline tests; PowerShell parse succeeded."
}
finally {
    Remove-Item Function:\az, Function:\Invoke-RestMethod, Function:\Start-Sleep
    Remove-Variable fixture -Scope Global
}
