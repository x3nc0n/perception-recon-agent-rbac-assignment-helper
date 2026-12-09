#requires -Version 7.2
$ErrorActionPreference = 'Stop'
$templatePath = Join-Path $PSScriptRoot '..\policy\azuredeploy.json'
$template = Get-Content -Raw $templatePath | ConvertFrom-Json -AsHashtable -Depth 100
$policy = @($template.resources | Where-Object type -eq 'Microsoft.Authorization/policyDefinitions')[0]
$initiative = @($template.resources | Where-Object type -eq 'Microsoft.Authorization/policySetDefinitions')[0]
$role = @($template.resources | Where-Object type -eq 'Microsoft.Authorization/roleDefinitions')[0]
$details = $policy.properties.policyRule.then.details
$subscriptionScope = '/subscriptions/44444444-4444-4444-8444-444444444444'
$agentId = '22222222-2222-4222-8222-222222222222'

function Assert($Condition, [string]$Message) {
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

# Evaluate only the condition operators used by this policy; unknown syntax fails closed.
function Test-Condition([hashtable]$Rule, [hashtable]$Fields) {
    if ($Rule.ContainsKey('allOf')) {
        foreach ($child in $Rule.allOf) {
            if (-not (Test-Condition $child $Fields)) { return $false }
        }
        return $true
    }
    if ($Rule.ContainsKey('anyOf')) {
        foreach ($child in $Rule.anyOf) {
            if (Test-Condition $child $Fields) { return $true }
        }
        return $false
    }
    $value = $Fields[$Rule.field]
    if ($Rule.ContainsKey('exists')) {
        return ($null -ne $value) -eq [bool]::Parse($Rule.exists)
    }
    if ($Rule.ContainsKey('equals')) { return [string]$value -eq $Rule.equals }
    if ($Rule.ContainsKey('like')) { return [string]$value -like $Rule.like }
    throw "Unsupported condition: $($Rule | ConvertTo-Json -Compress)"
}

Assert (Test-Condition $policy.properties.policyRule.if @{ type = 'Microsoft.Resources/subscriptions' }) 'subscriptions are evaluated'
foreach ($resourceType in @('Microsoft.Resources/subscriptions/resourceGroups', 'Microsoft.Compute/virtualMachines')) {
    Assert (-not (Test-Condition $policy.properties.policyRule.if @{ type = $resourceType })) 'RGs/resources must not trigger subscription grants'
}

foreach ($entry in $template.variables.roles) {
    $conditionJson = $details.existenceCondition | ConvertTo-Json -Depth 30
    $conditionJson = $conditionJson.Replace("[[parameters('agentId')]", $agentId).
        Replace("[[concat('*/providers/Microsoft.Authorization/roleDefinitions/', parameters('roleId'))]", "*/providers/Microsoft.Authorization/roleDefinitions/$($entry.id)").
        Replace('[[subscription().id]', $subscriptionScope)
    Assert (-not $conditionJson.Contains('[[')) 'all runtime condition expressions are covered by the fixtures'
    $condition = $conditionJson | ConvertFrom-Json -AsHashtable
    $fields = @{
        'Microsoft.Authorization/roleAssignments/principalId' = $agentId
        'Microsoft.Authorization/roleAssignments/roleDefinitionId' = "$subscriptionScope/providers/Microsoft.Authorization/roleDefinitions/$($entry.id)"
        'Microsoft.Authorization/roleAssignments/scope' = $subscriptionScope
    }
    Assert (Test-Condition $condition $fields) "$($entry.referenceId): existing grant satisfies the policy regardless of assignment name"
    $fields['Microsoft.Authorization/roleAssignments/condition'] = $null
    Assert (Test-Condition $condition $fields) "$($entry.referenceId): null condition is unconditional"
    $fields['Microsoft.Authorization/roleAssignments/condition'] = ''
    Assert (Test-Condition $condition $fields) "$($entry.referenceId): empty condition is unconditional"
    $fields['Microsoft.Authorization/roleAssignments/condition'] = 'restricted'
    Assert (-not (Test-Condition $condition $fields)) "$($entry.referenceId): conditional access must not satisfy the policy"
    $fields.Remove('Microsoft.Authorization/roleAssignments/condition')

    foreach ($scope in @("$subscriptionScope/resourceGroups/example", '/providers/Microsoft.Management/managementGroups/example', '/subscriptions/55555555-5555-4555-8555-555555555555')) {
        $fields['Microsoft.Authorization/roleAssignments/scope'] = $scope
        Assert (-not (Test-Condition $condition $fields)) "$($entry.referenceId): descendant, inherited, and other-subscription grants are not exact-scope grants"
    }
    $fields['Microsoft.Authorization/roleAssignments/scope'] = $subscriptionScope
    $fields['Microsoft.Authorization/roleAssignments/principalId'] = '33333333-3333-4333-8333-333333333333'
    Assert (-not (Test-Condition $condition $fields)) "$($entry.referenceId): another identity's grant is not accepted"
    $fields['Microsoft.Authorization/roleAssignments/principalId'] = $agentId.ToUpperInvariant()
    $fields['Microsoft.Authorization/roleAssignments/roleDefinitionId'] = '/providers/Microsoft.Authorization/roleDefinitions/00000000-0000-0000-0000-000000000000'
    Assert (-not (Test-Condition $condition $fields)) "$($entry.referenceId): another role is not accepted"
    $fields['Microsoft.Authorization/roleAssignments/roleDefinitionId'] = "/providers/Microsoft.Authorization/roleDefinitions/$($entry.id)"
    Assert (Test-Condition $condition $fields) "$($entry.referenceId): root-qualified built-in role IDs are accepted too"
}

$customRoleId = "[subscriptionResourceId('Microsoft.Authorization/roleDefinitions', variables('remediationRoleName'))]"
Assert ($details.roleDefinitionIds.Count -eq 1 -and $details.roleDefinitionIds[0] -eq $customRoleId) 'assignment wizard receives the deployed remediation role, not the agent reader roles'
Assert ($policy.dependsOn -contains $customRoleId) 'remediation role exists before the policy references it'
Assert ($role.properties.permissions[0].actions -contains 'Microsoft.Resources/deployments/*') 'MI can execute subscription deployments, not just assign roles'
Assert ($role.properties.permissions[0].actions -contains 'Microsoft.Authorization/roleAssignments/write') 'MI can create missing agent grants'
Assert (-not $initiative.properties.parameters.agentId.metadata.ContainsKey('assignPermissions')) 'principal GUID must not be used as an RBAC scope by the wizard'
Assert (-not @($template.resources | Where-Object type -in @('Microsoft.Authorization/policyAssignments', 'Microsoft.Authorization/roleAssignments')).Count) 'publishing definitions does not silently assign policy or grant access'

$deployment = $details.deployment
Assert ($deployment.location -eq '[deployment().location]') 'deployment region is resolved by the outer ARM deployment, not an unsupported policy function'
foreach ($name in @('agentId', 'roleId')) {
    Assert ($deployment.properties.parameters[$name].value -eq "[[parameters('$name')]") "$name is escaped through outer ARM and passed to remediation"
    Assert ($deployment.properties.template.parameters.ContainsKey($name)) "$name is declared by the remediation template"
}
$grant = $deployment.properties.template.resources[0]
Assert ($grant.properties.principalId -eq "[[parameters('agentId')]") 'remediation grants the Recon identity, not its own MI'
Assert ($grant.name -eq "[[guid(subscription().id, parameters('agentId'), parameters('roleId'))]") 'retry names include scope, principal and role to avoid collisions between grants'
Assert ($grant.properties.roleDefinitionId -eq "[[subscriptionResourceId('Microsoft.Authorization/roleDefinitions', parameters('roleId'))]") 'role resolution stays in the remediated subscription'

$referenceCopy = $initiative.properties.copy[0]
Assert ($referenceCopy.count -eq "[length(variables('roles'))]") 'each required role gets an independent compliance/remediation reference'
Assert ($referenceCopy.input.parameters.agentId.value -eq "[[parameters('agentId')]") 'initiative passes the supplied principal to its references'
Assert ($referenceCopy.input.parameters.roleId.value -eq "[variables('roles')[copyIndex('policyDefinitions')].id]") 'each initiative reference supplies its corresponding role'
$helperSource = Get-Content -Raw (Join-Path $PSScriptRoot '..\ReconAgent-Permissions.ps1')
Assert ($template.variables.roles.Count -eq 4) 'initiative includes all four Azure roles'
foreach ($entry in $template.variables.roles) {
    Assert ($helperSource.Contains("'$($entry.id)' =")) 'policy and helper use the same permission set'
    Assert ($policy.properties.parameters.roleId.allowedValues -contains $entry.id) 'every initiative role can be passed to the policy'
}

Write-Host 'All offline policy template checks passed. Azure deployment and portal behavior are not live-validated.'
