param(
    [switch]$SelfTest,
    [switch]$VerifyOnly
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$Repo = "milos-plavsic/enterprise-rag-system"
$Branch = "main"
$Root = Split-Path -Parent $PSScriptRoot
$PolicyPath = Join-Path $Root "security\main-branch-protection.json"

function Get-OptionalPropertyValue {
    param(
        [Parameter(Mandatory = $true)] [object]$Object,
        [Parameter(Mandatory = $true)] [string]$Name
    )
    $Property = $Object.PSObject.Properties[$Name]
    if ($null -eq $Property) {
        return $null
    }
    return $Property.Value
}

function Get-RequiredPropertyValue {
    param(
        [Parameter(Mandatory = $true)] [object]$Object,
        [Parameter(Mandatory = $true)] [string]$Name,
        [Parameter(Mandatory = $true)] [string]$Context
    )
    if ($null -eq $Object) {
        throw "Verification unverified: $Context object is missing."
    }
    $Property = $Object.PSObject.Properties[$Name]
    if ($null -eq $Property -or $null -eq $Property.Value) {
        throw "Verification unverified: $Context.$Name is missing or null."
    }
    return $Property.Value
}

function Get-RequiredBooleanControl {
    param(
        [Parameter(Mandatory = $true)] [object]$Object,
        [Parameter(Mandatory = $true)] [string]$Name,
        [Parameter(Mandatory = $true)] [string]$Context
    )
    $Control = Get-RequiredPropertyValue $Object $Name $Context
    $Enabled = Get-RequiredPropertyValue $Control "enabled" "$Context.$Name"
    if ($Enabled -isnot [bool]) {
        throw "Verification unverified: $Context.$Name.enabled is not a Boolean."
    }
    return $Enabled
}

function Assert-PolicyRequestShape {
    param(
        [Parameter(Mandatory = $true)] [object]$Policy
    )

    # Fail closed before the GitHub PUT. Do not rely on PowerShell's [bool]
    # coercion: a missing value, null, or non-empty string must never silently
    # become an apparently valid policy value.
    $StatusChecks = Get-RequiredPropertyValue $Policy "required_status_checks" "canonical policy"
    $Strict = Get-RequiredPropertyValue $StatusChecks "strict" "canonical policy.required_status_checks"
    if ($Strict -isnot [bool] -or $Strict -ne $true) {
        throw "Invalid canonical policy: required_status_checks.strict must be Boolean true."
    }

    $RootBooleanControls = @(
        @{ Name = "enforce_admins"; Expected = $true },
        @{ Name = "required_linear_history"; Expected = $true },
        @{ Name = "allow_force_pushes"; Expected = $false },
        @{ Name = "allow_deletions"; Expected = $false },
        @{ Name = "block_creations"; Expected = $false },
        @{ Name = "required_conversation_resolution"; Expected = $true },
        @{ Name = "lock_branch"; Expected = $false },
        @{ Name = "allow_fork_syncing"; Expected = $false }
    )
    foreach ($Control in $RootBooleanControls) {
        $Value = Get-RequiredPropertyValue $Policy $Control.Name "canonical policy"
        if ($Value -isnot [bool] -or $Value -ne [bool]$Control.Expected) {
            throw "Invalid canonical policy: $($Control.Name) must be Boolean $($Control.Expected)."
        }
    }

    $Reviews = Get-RequiredPropertyValue $Policy "required_pull_request_reviews" "canonical policy"
    $ReviewBooleanControls = @(
        @{ Name = "dismiss_stale_reviews"; Expected = $true },
        @{ Name = "require_last_push_approval"; Expected = $true }
    )
    foreach ($Control in $ReviewBooleanControls) {
        $Value = Get-RequiredPropertyValue $Reviews $Control.Name "canonical policy.required_pull_request_reviews"
        if ($Value -isnot [bool] -or $Value -ne [bool]$Control.Expected) {
            throw "Invalid canonical policy: required_pull_request_reviews.$($Control.Name) must be Boolean $($Control.Expected)."
        }
    }
    $CodeOwnerReviews = Get-RequiredPropertyValue $Reviews "require_code_owner_reviews" "canonical policy.required_pull_request_reviews"
    if ($CodeOwnerReviews -isnot [bool]) {
        throw "Invalid canonical policy: required_pull_request_reviews.require_code_owner_reviews must be Boolean."
    }
    $Approvals = Get-RequiredPropertyValue $Reviews "required_approving_review_count" "canonical policy.required_pull_request_reviews"
    if (($Approvals -isnot [int] -and $Approvals -isnot [long]) -or $Approvals -lt 1) {
        throw "Invalid canonical policy: at least one approving review must be required."
    }

    # Explicit null is required so an incomplete payload cannot accidentally
    # preserve an old push-restriction configuration.
    $RestrictionsProperty = $Policy.PSObject.Properties["restrictions"]
    if ($null -eq $RestrictionsProperty -or $null -ne $RestrictionsProperty.Value) {
        throw "Invalid canonical policy: restrictions must be explicitly null."
    }

    # Never allow a policy payload to introduce actors who can bypass review
    # requirements or dismiss reviews.
    Assert-NoActors "canonical dismissal restrictions" (Get-OptionalPropertyValue $Reviews "dismissal_restrictions")
    Assert-NoActors "canonical pull-request bypass allowances" (Get-OptionalPropertyValue $Reviews "bypass_pull_request_allowances")

    $HasContexts = $null -ne $StatusChecks.PSObject.Properties["contexts"]
    $HasChecks = $null -ne $StatusChecks.PSObject.Properties["checks"]

    if ($HasContexts -or -not $HasChecks) {
        throw "Invalid canonical policy: required_status_checks must use app-bound 'checks' and must not contain legacy 'contexts'."
    }

    if ($HasChecks) {
        $Checks = @($StatusChecks.checks)
        if ($Checks.Count -eq 0) {
            throw "Invalid canonical policy: app-bound required_status_checks.checks must not be empty."
        }
        foreach ($Check in $Checks) {
            if ($null -eq $Check) {
                throw "Invalid canonical policy: required status checks must not contain null entries."
            }
            $ContextProperty = $Check.PSObject.Properties["context"]
            if ($null -eq $ContextProperty -or $ContextProperty.Value -isnot [string] -or
                [string]::IsNullOrWhiteSpace($ContextProperty.Value)) {
                throw "Invalid canonical policy: every status check context must be a non-empty string."
            }
            $AppIdProperty = $Check.PSObject.Properties["app_id"]
            if ($null -eq $AppIdProperty -or $null -eq $AppIdProperty.Value) {
                throw "Invalid canonical policy: every app-bound required status check needs an app_id."
            }
            if ($AppIdProperty.Value -isnot [int] -and $AppIdProperty.Value -isnot [long]) {
                throw "Invalid canonical policy: every app_id must be an integer."
            }
            if ($AppIdProperty.Value -le 0) {
                throw "Invalid canonical policy: every app_id must be a positive integer."
            }
        }
        # Reject duplicate canonical pairs before any GitHub API mutation.
        Get-ValidatedStatusCheckKeys $Checks "canonical required status checks" | Out-Null

        # Bind the canonical PR check contract to the exact producer apps. This
        # prevents a valid-looking but incomplete/renamed/foreign check set from
        # being applied manually outside the CI test suite.
        $ExpectedCheckBindings = @(
        @{ context = "tests (3.11)"; app_id = 15368 },
        @{ context = "tests (3.12)"; app_id = 15368 },
        @{ context = "tests (3.13)"; app_id = 15368 },
        @{ context = "tests (3.14)"; app_id = 15368 },
        @{ context = "tests (3.15)"; app_id = 15368 },
        @{ context = "static"; app_id = 15368 },
        @{ context = "CodeQL (Python)"; app_id = 15368 },
        @{ context = "CodeQL"; app_id = 57789 },
        @{ context = "CodeQL original TLS regression gate"; app_id = 15368 },
        @{ context = "image"; app_id = 15368 },
        @{ context = "reference"; app_id = 15368 },
        @{ context = "Evaluate alpine-current"; app_id = 15368 },
        @{ context = "Evaluate python-alpine-3.25"; app_id = 15368 },
        @{ context = "Evaluate debian-bookworm"; app_id = 15368 },
        @{ context = "Evaluate debian-trixie"; app_id = 15368 },
        @{ context = "Evaluate chainguard-dev"; app_id = 15368 }
        )
        $ExpectedCheckPairs = @(
            $ExpectedCheckBindings | ForEach-Object { "$($_.context)|$($_.app_id)" } |
                Sort-Object -CaseSensitive
        )
        $ActualCheckPairs = @(
            $Checks | ForEach-Object { "$($_.context)|$($_.app_id)" } |
                Sort-Object -CaseSensitive
        )
        $CheckDiff = @(
            Compare-Object -ReferenceObject $ExpectedCheckPairs -DifferenceObject $ActualCheckPairs -CaseSensitive
        )
        if ($CheckDiff.Count -ne 0) {
            throw "Invalid canonical policy: required status checks do not match the reviewed 16-check PR contract. Diff: $(($CheckDiff | Out-String).Trim())"
        }
    }
}
function Get-ValidatedStatusCheckKeys {
    param(
        [Parameter(Mandatory = $true)] [object]$Checks,
        [Parameter(Mandatory = $true)] [string]$Context
    )

    if ($null -eq $Checks) {
        throw "Verification unverified: $Context collection is missing or null."
    }

    $Items = @($Checks)
    if ($Items.Count -eq 0) {
        throw "Verification unverified: $Context collection is empty."
    }

    $Seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $Keys = @()
    foreach ($Check in $Items) {
        if ($null -eq $Check) {
            throw "Verification unverified: $Context contains a null entry."
        }
        $ContextValue = Get-RequiredPropertyValue $Check "context" $Context
        if ($ContextValue -isnot [string] -or [string]::IsNullOrWhiteSpace($ContextValue)) {
            throw "Verification unverified: $Context.context must be a non-empty string."
        }

        $AppIdProperty = $Check.PSObject.Properties["app_id"]
        if ($null -eq $AppIdProperty) {
            throw "Verification unverified: $Context.app_id property is missing."
        }
        $AppId = $AppIdProperty.Value
        if ($null -ne $AppId -and $AppId -isnot [int] -and $AppId -isnot [long]) {
            throw "Verification unverified: $Context.app_id must be an integer or null."
        }
        if ($null -ne $AppId -and $AppId -le 0) {
            throw "Verification failed: $Context.app_id must be a positive integer."
        }

        $Key = "$ContextValue|$AppId"
        if (-not $Seen.Add($Key)) {
            throw "Verification unverified: $Context contains duplicate context/App ID pair '$Key'."
        }
        $Keys += $Key
    }
    return $Keys
}

function Assert-NoActors {
    param(
        [Parameter(Mandatory = $true)] [string]$Name,
        [object]$Value
    )
    if ($null -eq $Value) {
        return
    }
    foreach ($ActorType in @("users", "teams", "apps")) {
        $Property = $Value.PSObject.Properties[$ActorType]
        if ($null -ne $Property -and @($Property.Value).Count -ne 0) {
            throw "Verification failed: $Name contains $ActorType bypass/dismissal actors."
        }
    }
}

function Get-OptionalEnabledBooleanControl {
    param(
        [Parameter(Mandatory = $true)] [object]$Object,
        [Parameter(Mandatory = $true)] [string]$Name,
        [Parameter(Mandatory = $true)] [string]$Context
    )
    $Property = $Object.PSObject.Properties[$Name]
    if ($null -eq $Property) {
        return $null
    }
    if ($null -eq $Property.Value) {
        throw "Pre-update safety check unverified: $Context.$Name is null."
    }
    $Enabled = Get-RequiredPropertyValue $Property.Value "enabled" "$Context.$Name"
    if ($Enabled -isnot [bool]) {
        throw "Pre-update safety check unverified: $Context.$Name.enabled is not Boolean."
    }
    return $Enabled
}

function Assert-PolicyDoesNotWeakenExistingProtection {
    param(
        [Parameter(Mandatory = $true)] [object]$Expected,
        [Parameter(Mandatory = $true)] [object]$Current
    )

    # Do not PUT a replacement policy until the complete current protection
    # document has been read and checked for stronger controls that the
    # canonical request would otherwise overwrite.
    $CurrentReviews = Get-OptionalPropertyValue $Current "required_pull_request_reviews"
    if ($null -ne $CurrentReviews) {
        $ExpectedReviews = $Expected.required_pull_request_reviews

        $CurrentApprovalProperty = $CurrentReviews.PSObject.Properties["required_approving_review_count"]
        if ($null -ne $CurrentApprovalProperty) {
            $CurrentApprovalCount = $CurrentApprovalProperty.Value
            if (($CurrentApprovalCount -isnot [int] -and $CurrentApprovalCount -isnot [long]) -or $CurrentApprovalCount -lt 0) {
                throw "Pre-update safety check unverified: current approving-review count is invalid."
            }
            if ($CurrentApprovalCount -gt [int]$ExpectedReviews.required_approving_review_count) {
                throw "Pre-update safety check refused: current main requires more approving reviews than the canonical policy."
            }
        }

        foreach ($ReviewControl in @(
            @{ Name = "require_code_owner_reviews"; StricterValue = $true },
            @{ Name = "dismiss_stale_reviews"; StricterValue = $true },
            @{ Name = "require_last_push_approval"; StricterValue = $true }
        )) {
            $CurrentValue = Get-OptionalPropertyValue $CurrentReviews $ReviewControl.Name
            $ExpectedValue = Get-OptionalPropertyValue $ExpectedReviews $ReviewControl.Name
            if ($null -ne $CurrentValue -and $CurrentValue -isnot [bool]) {
                throw "Pre-update safety check unverified: current review control $($ReviewControl.Name) is not Boolean."
            }
            if ($CurrentValue -eq $ReviewControl.StricterValue -and $ExpectedValue -ne $ReviewControl.StricterValue) {
                throw "Pre-update safety check refused: canonical policy would weaken required_pull_request_reviews.$($ReviewControl.Name)."
            }
        }

        # Existing restrictions on who may dismiss reviews are not cleared.
        Assert-NoActors "current dismissal restrictions" (Get-OptionalPropertyValue $CurrentReviews "dismissal_restrictions")
    }

    $RootControls = @(
        @{ Name = "enforce_admins"; StricterValue = $true },
        @{ Name = "required_linear_history"; StricterValue = $true },
        @{ Name = "allow_force_pushes"; StricterValue = $false },
        @{ Name = "allow_deletions"; StricterValue = $false },
        @{ Name = "block_creations"; StricterValue = $true },
        @{ Name = "required_conversation_resolution"; StricterValue = $true },
        @{ Name = "lock_branch"; StricterValue = $true },
        @{ Name = "allow_fork_syncing"; StricterValue = $false }
    )
    foreach ($Control in $RootControls) {
        $CurrentValue = Get-OptionalEnabledBooleanControl $Current $Control.Name "current branch protection"
        $ExpectedValue = [bool](Get-OptionalPropertyValue $Expected $Control.Name)
        if ($null -ne $CurrentValue -and $CurrentValue -eq $Control.StricterValue -and
            $ExpectedValue -ne $Control.StricterValue) {
            throw "Pre-update safety check refused: canonical policy would weaken $($Control.Name)."
        }
    }

    # Non-null push restrictions can limit who may push to main. The canonical
    # null policy must not erase an existing allow-list.
    $CurrentRestrictions = Get-OptionalPropertyValue $Current "restrictions"
    if ($null -ne $CurrentRestrictions) {
        foreach ($ActorType in @("users", "teams", "apps")) {
            $Property = $CurrentRestrictions.PSObject.Properties[$ActorType]
            if ($null -ne $Property -and @($Property.Value).Count -gt 0) {
                throw "Pre-update safety check refused: current push restrictions contain $ActorType and would be removed."
            }
        }
    }

    # Existing status checks may only be removed when they are the known
    # protected-main-only DHI dev context. That job is skipped on PR refs and is
    # not evidence of a pre-merge control. Unknown existing checks are retained
    # by refusing the update until the canonical contract is reviewed.
    $CurrentStatusChecks = Get-OptionalPropertyValue $Current "required_status_checks"
    if ($null -ne $CurrentStatusChecks) {
        $CurrentEntriesProperty = $CurrentStatusChecks.PSObject.Properties["checks"]
        if ($null -ne $CurrentEntriesProperty -and $null -ne $CurrentEntriesProperty.Value) {
            $CurrentEntries = @($CurrentEntriesProperty.Value)
        }
        else {
            $CurrentEntries = @()
            $LegacyContextsProperty = $CurrentStatusChecks.PSObject.Properties["contexts"]
            if ($null -ne $LegacyContextsProperty) {
                foreach ($Context in @($LegacyContextsProperty.Value)) {
                    $CurrentEntries += [pscustomobject]@{ context = [string]$Context; app_id = $null }
                }
            }
        }

        $ExpectedPairs = @(
            Get-ValidatedStatusCheckKeys $Expected.required_status_checks.checks "canonical required status checks" |
                Sort-Object -CaseSensitive
        )
        if ($CurrentEntries.Count -gt 0) {
            $CurrentPairs = @(Get-ValidatedStatusCheckKeys $CurrentEntries "current required status checks")
            foreach ($Pair in $CurrentPairs) {
                if ($Pair -notin $ExpectedPairs -and $Pair -ne "Evaluate docker-hardened-dev|15368") {
                    throw "Pre-update safety check refused: current required status check '$Pair' is not represented in the canonical policy."
                }
            }
        }

        $CurrentStrict = Get-OptionalPropertyValue $CurrentStatusChecks "strict"
        if ($null -ne $CurrentStrict -and $CurrentStrict -isnot [bool]) {
            throw "Pre-update safety check unverified: current required_status_checks.strict is not Boolean."
        }
        if ($CurrentStrict -eq $true -and $Expected.required_status_checks.strict -ne $true) {
            throw "Pre-update safety check refused: canonical policy would disable strict/up-to-date checks."
        }
    }
}
function Assert-BranchProtectionMatchesPolicy {
    param(
        [Parameter(Mandatory = $true)] [object]$Expected,
        [Parameter(Mandatory = $true)] [object]$Actual,
        [Parameter(Mandatory = $true)] [object]$BranchState
    )

    if ($BranchState.protected -ne $true) {
        throw "Verification failed: main is not reported as protected."
    }

    $ActualStatusChecks = Get-RequiredPropertyValue $Actual "required_status_checks" "branch protection"
    $ActualStrict = Get-RequiredPropertyValue $ActualStatusChecks "strict" "required_status_checks"
    if ($ActualStrict -isnot [bool] -or $ActualStrict -ne [bool]$Expected.required_status_checks.strict) {
        throw "Verification failed or unverified: strict/up-to-date status-check policy differs or is not Boolean."
    }
    $ActualAdmins = Get-RequiredBooleanControl $Actual "enforce_admins" "branch protection"
    if ($ActualAdmins -ne [bool]$Expected.enforce_admins) {
        throw "Verification failed: admin enforcement differs."
    }

    $ExpectedReviews = $Expected.required_pull_request_reviews
    $ActualReviews = Get-RequiredPropertyValue $Actual "required_pull_request_reviews" "branch protection"
    foreach ($ReviewField in @("dismiss_stale_reviews", "require_code_owner_reviews", "required_approving_review_count", "require_last_push_approval")) {
        $ActualReviewValue = Get-RequiredPropertyValue $ActualReviews $ReviewField "required_pull_request_reviews"
        if ($null -eq $ActualReviewValue) {
            throw "Verification unverified: required_pull_request_reviews.$ReviewField is null."
        }
        if ($ReviewField -in @("dismiss_stale_reviews", "require_code_owner_reviews", "require_last_push_approval") -and $ActualReviewValue -isnot [bool]) {
            throw "Verification unverified: required_pull_request_reviews.$ReviewField is not Boolean."
        }
        if ($ReviewField -eq "required_approving_review_count" -and ($ActualReviewValue -isnot [int] -and $ActualReviewValue -isnot [long])) {
            throw "Verification unverified: required_pull_request_reviews.$ReviewField is not an integer."
        }
        if ($ActualReviewValue -ne $ExpectedReviews.$ReviewField) {
            throw "Verification failed: required_pull_request_reviews.$ReviewField differs from canonical policy."
        }
    }

    Assert-NoActors "dismissal restrictions" (Get-OptionalPropertyValue $ActualReviews "dismissal_restrictions")
    Assert-NoActors "pull-request bypass allowances" (Get-OptionalPropertyValue $ActualReviews "bypass_pull_request_allowances")

    if ($null -eq $Expected.restrictions) {
        $ActualRestrictions = Get-OptionalPropertyValue $Actual "restrictions"
        if ($null -ne $ActualRestrictions) {
            throw "Verification failed: push restrictions exist although canonical policy requires none."
        }
    }
    else {
        throw "Verification failed: verifier does not support non-null push restrictions."
    }

    $BooleanControls = @(
        @("required_linear_history", "required_linear_history"),
        @("allow_force_pushes", "allow_force_pushes"),
        @("allow_deletions", "allow_deletions"),
        @("block_creations", "block_creations"),
        @("required_conversation_resolution", "required_conversation_resolution"),
        @("lock_branch", "lock_branch"),
        @("allow_fork_syncing", "allow_fork_syncing")
    )
    foreach ($Control in $BooleanControls) {
        $ExpectedName = $Control[0]
        $ActualName = $Control[1]
        $ExpectedValue = [bool](Get-OptionalPropertyValue $Expected $ExpectedName)
        $ActualValue = Get-RequiredBooleanControl $Actual $ActualName "branch protection"
        if ($ActualValue -ne $ExpectedValue) {
            throw "Verification failed: $ExpectedName differs from canonical policy."
        }
    }

    $ExpectedChecks = @(
        Get-ValidatedStatusCheckKeys $Expected.required_status_checks.checks "canonical required status checks" |
            Sort-Object -CaseSensitive
    )
    $ActualCheckEntries = Get-RequiredPropertyValue $ActualStatusChecks "checks" "required_status_checks"
    $ActualChecks = @(
        Get-ValidatedStatusCheckKeys $ActualCheckEntries "live required status checks" |
            Sort-Object -CaseSensitive
    )
    $Diff = @(Compare-Object -ReferenceObject $ExpectedChecks -DifferenceObject $ActualChecks -CaseSensitive)
    if ($Diff.Count -ne 0) {
        $Rendered = ($Diff | Out-String).Trim()
        throw "Verification failed: required status checks differ from policy.`n$Rendered"
    }
}

if (-not (Test-Path -LiteralPath $PolicyPath)) {
    throw "Missing canonical branch-protection policy: $PolicyPath"
}
$Expected = Get-Content -LiteralPath $PolicyPath -Raw | ConvertFrom-Json

Assert-PolicyRequestShape $Expected

if ($SelfTest) {
    $Fixture = [pscustomobject]@{
        required_status_checks = [pscustomobject]@{
            strict = [bool]$Expected.required_status_checks.strict
            checks = @($Expected.required_status_checks.checks)
        }
        enforce_admins = [pscustomobject]@{ enabled = [bool]$Expected.enforce_admins }
        required_pull_request_reviews = [pscustomobject]@{
            dismiss_stale_reviews = [bool]$Expected.required_pull_request_reviews.dismiss_stale_reviews
            require_code_owner_reviews = [bool]$Expected.required_pull_request_reviews.require_code_owner_reviews
            required_approving_review_count = [int]$Expected.required_pull_request_reviews.required_approving_review_count
            require_last_push_approval = [bool]$Expected.required_pull_request_reviews.require_last_push_approval
            dismissal_restrictions = [pscustomobject]@{ users = @(); teams = @(); apps = @() }
            bypass_pull_request_allowances = [pscustomobject]@{ users = @(); teams = @(); apps = @() }
        }
        restrictions = $null
        required_linear_history = [pscustomobject]@{ enabled = [bool]$Expected.required_linear_history }
        allow_force_pushes = [pscustomobject]@{ enabled = [bool]$Expected.allow_force_pushes }
        allow_deletions = [pscustomobject]@{ enabled = [bool]$Expected.allow_deletions }
        block_creations = [pscustomobject]@{ enabled = [bool]$Expected.block_creations }
        required_conversation_resolution = [pscustomobject]@{ enabled = [bool]$Expected.required_conversation_resolution }
        lock_branch = [pscustomobject]@{ enabled = [bool]$Expected.lock_branch }
        allow_fork_syncing = [pscustomobject]@{ enabled = [bool]$Expected.allow_fork_syncing }
    }
    $BranchFixture = [pscustomobject]@{ protected = $true }

    Assert-BranchProtectionMatchesPolicy $Expected $Fixture $BranchFixture
    Assert-PolicyDoesNotWeakenExistingProtection $Expected $Fixture

    $StricterApprovalFixture = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $StricterApprovalFixture.required_pull_request_reviews.required_approving_review_count = 2
    $Rejected = $false
    try {
        Assert-PolicyDoesNotWeakenExistingProtection $Expected $StricterApprovalFixture
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: pre-update guard accepted a reduction in required approving reviews."
    }

    $CodeOwnerFixture = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $CodeOwnerFixture.required_pull_request_reviews.require_code_owner_reviews = $true
    $Rejected = $false
    try {
        Assert-PolicyDoesNotWeakenExistingProtection $Expected $CodeOwnerFixture
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: pre-update guard accepted removal of required code-owner reviews."
    }

    $PushRestrictionFixture = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $PushRestrictionFixture.restrictions = [pscustomobject]@{ users = @("release-manager"); teams = @(); apps = @() }
    $Rejected = $false
    try {
        Assert-PolicyDoesNotWeakenExistingProtection $Expected $PushRestrictionFixture
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: pre-update guard accepted removal of a push restriction."
    }

    $ExtraCheckFixture = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $ExtraCheckFixture.required_status_checks.checks = @($ExtraCheckFixture.required_status_checks.checks) + @(
        [pscustomobject]@{ context = "unreviewed-extra-check"; app_id = 15368 }
    )
    $Rejected = $false
    try {
        Assert-PolicyDoesNotWeakenExistingProtection $Expected $ExtraCheckFixture
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: pre-update guard accepted removal of an unknown required status check."
    }

    $KnownDhiCheckFixture = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $KnownDhiCheckFixture.required_status_checks.checks = @($KnownDhiCheckFixture.required_status_checks.checks) + @(
        [pscustomobject]@{ context = "Evaluate docker-hardened-dev"; app_id = 15368 }
    )
    Assert-PolicyDoesNotWeakenExistingProtection $Expected $KnownDhiCheckFixture

    $PolicyCases = @(
        @{ Name = "policy_strict_false"; Apply = { param($x) $x.required_status_checks.strict = $false } },
        @{ Name = "policy_admin_enforcement_false"; Apply = { param($x) $x.enforce_admins = $false } },
        @{ Name = "policy_missing_admin_enforcement"; Apply = { param($x) $null = $x.PSObject.Properties.Remove("enforce_admins") } },
        @{ Name = "policy_stale_reviews_false"; Apply = { param($x) $x.required_pull_request_reviews.dismiss_stale_reviews = $false } },
        @{ Name = "policy_zero_approvals"; Apply = { param($x) $x.required_pull_request_reviews.required_approving_review_count = 0 } },
        @{ Name = "policy_latest_push_approval_false"; Apply = { param($x) $x.required_pull_request_reviews.require_last_push_approval = $false } },
        @{ Name = "policy_linear_history_false"; Apply = { param($x) $x.required_linear_history = $false } },
        @{ Name = "policy_force_pushes_true"; Apply = { param($x) $x.allow_force_pushes = $true } },
        @{ Name = "policy_deletions_true"; Apply = { param($x) $x.allow_deletions = $true } },
        @{ Name = "policy_conversation_resolution_false"; Apply = { param($x) $x.required_conversation_resolution = $false } },
        @{ Name = "policy_missing_restrictions"; Apply = { param($x) $null = $x.PSObject.Properties.Remove("restrictions") } },
        @{ Name = "policy_push_restrictions_added"; Apply = { param($x) $x.restrictions = [pscustomobject]@{ users = @("unexpected"); teams = @(); apps = @() } } },
        @{ Name = "policy_bypass_actor_added"; Apply = { param($x) $x.required_pull_request_reviews | Add-Member -NotePropertyName bypass_pull_request_allowances -NotePropertyValue ([pscustomobject]@{ users = @(); teams = @(); apps = @("unexpected") }) } },
        @{ Name = "policy_legacy_contexts_variant"; Apply = {
            param($x)
            $null = $x.required_status_checks.PSObject.Properties.Remove("checks")
            $x.required_status_checks | Add-Member -NotePropertyName contexts -NotePropertyValue @("tests (3.11)")
        } },
        @{ Name = "policy_missing_required_check"; Apply = { param($x) $x.required_status_checks.checks = @($x.required_status_checks.checks | Select-Object -Skip 1) } },
        @{ Name = "policy_wrong_check_app_id"; Apply = { param($x) $x.required_status_checks.checks[0].app_id = 57789 } },
        @{ Name = "policy_private_dhi_check_injected"; Apply = {
            param($x)
            $x.required_status_checks.checks[0].context = "Evaluate docker-hardened-dev"
        } }
    )
    foreach ($Case in $PolicyCases) {
        $CandidatePolicy = $Expected | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        & $Case.Apply $CandidatePolicy
        $Rejected = $false
        try {
            Assert-PolicyRequestShape $CandidatePolicy
        }
        catch {
            $Rejected = $true
        }
        if (-not $Rejected) {
            throw "Self-test failed: canonical policy preflight accepted weakened/malformed field '$($Case.Name)'."
        }
    }

    $Cases = @(
        @{ Name = "strict"; Apply = { param($x) $x.required_status_checks.strict = -not $x.required_status_checks.strict } },
        @{ Name = "enforce_admins"; Apply = { param($x) $x.enforce_admins.enabled = -not $x.enforce_admins.enabled } },
        @{ Name = "dismiss_stale_reviews"; Apply = { param($x) $x.required_pull_request_reviews.dismiss_stale_reviews = -not $x.required_pull_request_reviews.dismiss_stale_reviews } },
        @{ Name = "require_code_owner_reviews"; Apply = { param($x) $x.required_pull_request_reviews.require_code_owner_reviews = -not $x.required_pull_request_reviews.require_code_owner_reviews } },
        @{ Name = "required_approving_review_count"; Apply = { param($x) $x.required_pull_request_reviews.required_approving_review_count = 0 } },
        @{ Name = "require_last_push_approval"; Apply = { param($x) $x.required_pull_request_reviews.require_last_push_approval = -not $x.required_pull_request_reviews.require_last_push_approval } },
        @{ Name = "dismissal_restrictions"; Apply = { param($x) $x.required_pull_request_reviews.dismissal_restrictions.users = @("unexpected") } },
        @{ Name = "bypass_pull_request_allowances"; Apply = { param($x) $x.required_pull_request_reviews.bypass_pull_request_allowances.apps = @("unexpected") } },
        @{ Name = "restrictions"; Apply = { param($x) $x.restrictions = [pscustomobject]@{ users = @("unexpected"); teams = @(); apps = @() } } },
        @{ Name = "required_linear_history"; Apply = { param($x) $x.required_linear_history.enabled = -not $x.required_linear_history.enabled } },
        @{ Name = "allow_force_pushes"; Apply = { param($x) $x.allow_force_pushes.enabled = -not $x.allow_force_pushes.enabled } },
        @{ Name = "allow_deletions"; Apply = { param($x) $x.allow_deletions.enabled = -not $x.allow_deletions.enabled } },
        @{ Name = "block_creations"; Apply = { param($x) $x.block_creations.enabled = -not $x.block_creations.enabled } },
        @{ Name = "required_conversation_resolution"; Apply = { param($x) $x.required_conversation_resolution.enabled = -not $x.required_conversation_resolution.enabled } },
        @{ Name = "lock_branch"; Apply = { param($x) $x.lock_branch.enabled = -not $x.lock_branch.enabled } },
        @{ Name = "allow_fork_syncing"; Apply = { param($x) $x.allow_fork_syncing.enabled = -not $x.allow_fork_syncing.enabled } },
        @{ Name = "required_checks"; Apply = { param($x) $x.required_status_checks.checks = @($x.required_status_checks.checks | Select-Object -Skip 1) } },
        @{ Name = "status_check_app_id_string"; Apply = { param($x) $x.required_status_checks.checks[0].app_id = [string]$x.required_status_checks.checks[0].app_id } },
        @{ Name = "status_check_context_empty"; Apply = { param($x) $x.required_status_checks.checks[0].context = " " } },
        @{ Name = "status_check_context_case_mismatch"; Apply = {
            param($x)
            $original = [string]$x.required_status_checks.checks[0].context
            $upper = $original.ToUpperInvariant()
            $x.required_status_checks.checks[0].context = if ($original -ceq $upper) { $original.ToLowerInvariant() } else { $upper }
        } },
        @{ Name = "status_check_duplicate_pair"; Apply = { param($x) $x.required_status_checks.checks = @($x.required_status_checks.checks) + @($x.required_status_checks.checks[0]) } },
        @{ Name = "status_check_null_app_id"; Apply = { param($x) $x.required_status_checks.checks[0].app_id = $null } },
        @{ Name = "status_check_zero_app_id"; Apply = { param($x) $x.required_status_checks.checks[0].app_id = 0 } },
        @{ Name = "status_check_negative_app_id"; Apply = { param($x) $x.required_status_checks.checks[0].app_id = -1 } }
    )

    $CaseOnlyDuplicate = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $OriginalContext = [string]$CaseOnlyDuplicate.required_status_checks.checks[0].context
    $CaseVariant = if ($OriginalContext -ceq $OriginalContext.ToUpperInvariant()) {
        $OriginalContext.ToLowerInvariant()
    } else {
        $OriginalContext.ToUpperInvariant()
    }
    $CaseOnlyDuplicate.required_status_checks.checks = @($CaseOnlyDuplicate.required_status_checks.checks) + @(
        [pscustomobject]@{
            context = $CaseVariant
            app_id = $CaseOnlyDuplicate.required_status_checks.checks[0].app_id
        }
    )
    $Rejected = $false
    try {
        Assert-BranchProtectionMatchesPolicy $Expected $CaseOnlyDuplicate $BranchFixture
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: verifier accepted case-only duplicate context/App ID pairs."
    }

    $SharedContextDifferentApps = @(
        [pscustomobject]@{ context = "shared-context"; app_id = 15368 },
        [pscustomobject]@{ context = "shared-context"; app_id = 57789 }
    )
    $SharedContextKeys = @(Get-ValidatedStatusCheckKeys $SharedContextDifferentApps "distinct App ID self-test")
    if ($SharedContextKeys.Count -ne 2 -or $SharedContextKeys[0] -eq $SharedContextKeys[1]) {
        throw "Self-test failed: distinct App IDs sharing a context were not treated as distinct checks."
    }

    foreach ($Case in $Cases) {
        $Candidate = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        & $Case.Apply $Candidate
        $Rejected = $false
        try {
            Assert-BranchProtectionMatchesPolicy $Expected $Candidate $BranchFixture
        }
        catch {
            $Rejected = $true
        }
        if (-not $Rejected) {
            throw "Self-test failed: verifier accepted mutated field '$($Case.Name)'."
        }
    }

    foreach ($InvalidAppId in @(0, -1)) {
        $InvalidCanonicalPolicy = $Expected | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        $InvalidCanonicalPolicy.required_status_checks.checks[0].app_id = $InvalidAppId
        $Rejected = $false
        try {
            Assert-PolicyRequestShape $InvalidCanonicalPolicy
        }
        catch {
            $Rejected = $true
        }
        if (-not $Rejected) {
            throw "Self-test failed: canonical request preflight accepted non-positive app_id '$InvalidAppId'."
        }
    }

    $DuplicateCanonicalPolicy = $Expected | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $DuplicateCanonicalPolicy.required_status_checks.checks = @($DuplicateCanonicalPolicy.required_status_checks.checks) + @($DuplicateCanonicalPolicy.required_status_checks.checks[0])
    $Rejected = $false
    try {
        Assert-PolicyRequestShape $DuplicateCanonicalPolicy
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: canonical request preflight accepted duplicate context/App ID pairs."
    }

    foreach ($MissingReviewField in @("dismiss_stale_reviews", "require_code_owner_reviews", "required_approving_review_count", "require_last_push_approval")) {
        $Candidate = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        $Candidate.required_pull_request_reviews.PSObject.Properties.Remove($MissingReviewField)
        $Rejected = $false
        try {
            Assert-BranchProtectionMatchesPolicy $Expected $Candidate $BranchFixture
        }
        catch {
            $Rejected = $true
        }
        if (-not $Rejected) {
            throw "Self-test failed: verifier accepted missing required review field '$MissingReviewField'."
        }
    }

    $MissingReviewObject = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $MissingReviewObject.PSObject.Properties.Remove("required_pull_request_reviews")
    $Rejected = $false
    try {
        Assert-BranchProtectionMatchesPolicy $Expected $MissingReviewObject $BranchFixture
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: verifier accepted missing required_pull_request_reviews object."
    }

    $MissingStrict = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $MissingStrict.required_status_checks.PSObject.Properties.Remove("strict")
    $Rejected = $false
    try {
        Assert-BranchProtectionMatchesPolicy $Expected $MissingStrict $BranchFixture
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: verifier accepted missing required_status_checks.strict."
    }

    $MissingAdminEnabled = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $MissingAdminEnabled.enforce_admins.PSObject.Properties.Remove("enabled")
    $Rejected = $false
    try {
        Assert-BranchProtectionMatchesPolicy $Expected $MissingAdminEnabled $BranchFixture
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: verifier accepted missing enforce_admins.enabled."
    }

    $MissingAdminControl = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $MissingAdminControl.PSObject.Properties.Remove("enforce_admins")
    $Rejected = $false
    try {
        Assert-BranchProtectionMatchesPolicy $Expected $MissingAdminControl $BranchFixture
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: verifier accepted missing enforce_admins."
    }

    $OmittedNullFixture = $Fixture | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    $OmittedNullFixture.PSObject.Properties.Remove("restrictions")
    Assert-BranchProtectionMatchesPolicy $Expected $OmittedNullFixture $BranchFixture

    $UnprotectedBranch = [pscustomobject]@{ protected = $false }
    $Rejected = $false
    try {
        Assert-BranchProtectionMatchesPolicy $Expected $Fixture $UnprotectedBranch
    }
    catch {
        $Rejected = $true
    }
    if (-not $Rejected) {
        throw "Self-test failed: verifier accepted an unprotected main branch."
    }

    Write-Host "SELF-TEST VERIFIED: branch-protection readback rejects every canonical policy drift case."
    exit 0
}

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw "GitHub CLI (gh) is required."
}

& gh auth status --hostname github.com 1>$null
if ($LASTEXITCODE -ne 0) {
    throw "GitHub CLI is not authenticated for github.com."
}

$BeforeRaw = & gh api -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2026-03-10" "repos/$Repo/branches/$Branch/protection"
if ($LASTEXITCODE -ne 0) {
    throw "Could not inspect current branch protection. No update was attempted."
}
$Before = $BeforeRaw | ConvertFrom-Json
Assert-PolicyDoesNotWeakenExistingProtection $Expected $Before

if (-not $VerifyOnly) {
    Write-Host "Applying canonical protection policy to $Repo/$Branch..."
    & gh api `
        --method PUT `
        -H "Accept: application/vnd.github+json" `
        -H "X-GitHub-Api-Version: 2026-03-10" `
        "repos/$Repo/branches/$Branch/protection" `
        --input $PolicyPath 1>$null
    if ($LASTEXITCODE -ne 0) {
        throw "GitHub rejected the branch-protection update."
    }
}
else {
    Write-Host "Read-only verification of live protection policy for $Repo/$Branch..."
}

$ActualRaw = & gh api `
    -H "Accept: application/vnd.github+json" `
    -H "X-GitHub-Api-Version: 2026-03-10" `
    "repos/$Repo/branches/$Branch/protection"
if ($LASTEXITCODE -ne 0) {
    throw "Could not read back branch protection."
}
$Actual = $ActualRaw | ConvertFrom-Json

$BranchRaw = & gh api `
    -H "Accept: application/vnd.github+json" `
    -H "X-GitHub-Api-Version: 2026-03-10" `
    "repos/$Repo/branches/$Branch"
if ($LASTEXITCODE -ne 0) {
    throw "Could not read back branch metadata."
}
$BranchState = $BranchRaw | ConvertFrom-Json

Assert-BranchProtectionMatchesPolicy $Expected $Actual $BranchState

$ActualChecks = @(
    $Actual.required_status_checks.checks |
        ForEach-Object { "$($_.context)|$($_.app_id)" } |
        Sort-Object
)

Write-Host "VERIFIED: main branch protection exactly matches security/main-branch-protection.json"
Write-Host "Required checks: $($ActualChecks.Count); strict=true; admins enforced; reviews/latest-push approval enforced; no bypass actors; force-push/deletion disabled."
