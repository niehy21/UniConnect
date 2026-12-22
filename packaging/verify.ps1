# Read-only verification. Never run the installer on the build machine.
$summary = Get-ECProperty $db SummaryInformation @(0)
try {
    if ((Get-ECProperty $summary Property @(7)) -ne 'x64;2052' -or
        (Get-ECProperty $summary Property @(9)) -ne $package -or
        (Get-ECProperty $summary Property @(15)) -ne 2) { throw 'Invalid package metadata.' }
} finally { Close-ECObject $summary }

$expected = @{
    File = $payload.Count; Component = $payload.Count + 1; FeatureComponents = $payload.Count + 1
    Feature = 2; CheckBox = 1; CreateFolder = 1
    Shortcut = 3; Upgrade = 2; RemoveFile = 5; Dialog = 7; Media = 1
    Registry = 1; RegLocator = 1; AppSearch = 1; CustomAction = 3; Signature = 0
}
foreach ($table in $expected.Keys) {
    $rows = @(Get-ECColumn "SELECT * FROM $table")
    if ($rows.Count -ne $expected[$table]) { throw "Unexpected row count for $table." }
}
$reg = "Root = 2 AND ``Key`` = 'SOFTWARE\UniConnect' AND Name = 'InstallDir'"
if ((Get-ECColumn "SELECT Value FROM Registry WHERE $reg AND Component_ = 'cmpClient'") -ne '[INSTALLDIR]' -or
    (Get-ECColumn "SELECT Signature_ FROM RegLocator WHERE $reg AND Type = 18") -ne 'ExistingDir' -or
    (Get-ECColumn "SELECT Property FROM AppSearch WHERE Signature_ = 'ExistingDir'") -ne 'INSTALLDIR' -or
    (Get-ECColumn "SELECT Target FROM CustomAction WHERE Action = 'SetInstallLocation' AND Type = 51 AND Source = 'ARPINSTALLLOCATION'") -ne '[INSTALLDIR]' -or
    (Get-ECColumn "SELECT Value FROM Property WHERE Property = 'SecureCustomProperties'") -notmatch '(^|;)INSTALLDIR(;|$)') {
    throw 'Unexpected installation path or registry operation.'
}
foreach ($sequence in 'InstallUISequence','InstallExecuteSequence') {
    if ((Get-ECColumn "SELECT Action FROM $sequence WHERE Action = 'MigrateFeatureStates' AND Sequence = 1050") -ne 'MigrateFeatureStates') {
        throw "Missing feature migration in $sequence."
    }
    if ((Get-ECColumn "SELECT Action FROM $sequence WHERE Action = 'AppSearch' AND Sequence < 800") -ne 'AppSearch') {
        throw "Missing installation path search in $sequence."
    }
}
foreach ($action in 'SetInstallLocation','RemoveRegistryValues','WriteRegistryValues') {
    if ((Get-ECColumn "SELECT Action FROM InstallExecuteSequence WHERE Action = '$action'") -ne $action) {
        throw "Missing installer action $action."
    }
}
$taskName = 'UniConnect Login (' + $upgrade.Trim('{}') + ')'
if ((Get-ECColumn "SELECT Target FROM CustomAction WHERE Action = 'RemoveLoginTask' AND Type = 3682 AND Source = 'System64Folder'") -ne
        ('"[System64Folder]schtasks.exe" /Delete /TN "' + $taskName + '" /F') -or
    (Get-ECColumn "SELECT Condition FROM InstallExecuteSequence WHERE Action = 'RemoveLoginTask' AND Sequence = 1700") -ne
        'Installed AND REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE') {
    throw 'Unexpected startup task cleanup.'
}
if ((Get-ECColumn "SELECT Argument FROM ControlEvent WHERE Dialog_ = 'Install' AND Event = 'SpawnDialog'") -ne 'Browse' -or
    (Get-ECColumn "SELECT Event FROM ControlEvent WHERE Dialog_ = 'Browse' AND Control_ = 'Cancel' AND Ordering = 1") -ne 'Reset' -or
    @(Get-ECColumn "SELECT Control FROM Control WHERE Type = 'PathEdit' AND Property = 'INSTALLDIR'").Count -ne 2 -or
    @(Get-ECColumn "SELECT Dialog_ FROM ControlEvent WHERE Event = 'SetTargetPath' AND Argument = 'INSTALLDIR' AND Ordering = 1").Count -ne 2) {
    throw 'Installation folder selection or validation is missing.'
}
if (@(Get-ECColumn "SELECT Component FROM Component WHERE Directory_ = 'INSTALLDIR' AND Attributes = 256 AND KeyPath IS NOT NULL").Count -ne $payload.Count -or
    (Get-ECColumn "SELECT WkDir FROM Shortcut WHERE Shortcut = 'App'") -ne 'INSTALLDIR') {
    throw 'The payload and shortcut must use the same custom installation directory.'
}
# Higher versions must be detection-only, including pre-release builds whose
# version numbers exceed 1.0.0. Check the committed MSI, not the input rows.
if ((Get-ECColumn "SELECT ActionProperty FROM Upgrade WHERE UpgradeCode = '$upgrade' AND VersionMin = '$version' AND VersionMax IS NULL AND Attributes = 2") -ne 'UCNEWER' -or
    (Get-ECColumn "SELECT ActionProperty FROM Upgrade WHERE UpgradeCode = '$upgrade' AND VersionMin IS NULL AND VersionMax = '$version' AND Attributes = 513") -ne 'UCREPLACE' -or
    'Installed OR NOT UCNEWER' -notin (Get-ECColumn 'SELECT Condition FROM LaunchCondition')) {
    throw 'Unexpected upgrade or downgrade policy.'
}
$keys = @(Get-ECColumn 'SELECT File FROM File ORDER BY Sequence')
if (Compare-Object $keys @($payload.Keys) -SyncWindow 0) { throw 'Cabinet order mismatch.' }
$shortcuts = @(Get-ECColumn "SELECT Name FROM Shortcut WHERE Directory_ = 'menuDir'")
if (Compare-Object $shortcuts @('UNICON~1|UniConnect','UNINST~1|卸载 UniConnect')) {
    throw 'Unexpected Start menu shortcut names.'
}
if ((Get-ECColumn "SELECT Target FROM Shortcut WHERE Shortcut = 'Uninstall' AND Component_ = 'cmpUninstaller'") -ne '[#Uninstaller]' -or
    (Get-ECColumn "SELECT FileName FROM File WHERE File = 'Uninstaller' AND Component_ = 'cmpUninstaller'") -ne 'uninst.exe' -or
    (Get-ECColumn "SELECT Feature_ FROM FeatureComponents WHERE Component_ = 'cmpUninstaller'") -ne 'Main' -or
    (Get-ECColumn "SELECT Directory_ FROM Component WHERE Component = 'cmpUninstaller' AND KeyPath = 'Uninstaller'") -ne 'INSTALLDIR') {
    throw 'Missing native uninstall entry point.'
}
if ((Get-ECColumn "SELECT Target FROM Shortcut WHERE Shortcut = 'DesktopApp' AND Directory_ = 'DesktopFolder' AND Component_ = 'cmpDesktop' AND WkDir = 'INSTALLDIR'") -ne '[#Client]' -or
    (Get-ECColumn "SELECT Feature_ FROM FeatureComponents WHERE Component_ = 'cmpDesktop'") -ne 'Desktop' -or
    (Get-ECColumn "SELECT Directory_ FROM CreateFolder WHERE Component_ = 'cmpDesktop'") -ne 'INSTALLDIR' -or
    (Get-ECColumn "SELECT Value FROM CheckBox WHERE Property = 'DesktopChoice'") -ne '1' -or
    (Get-ECColumn "SELECT Action FROM InstallExecuteSequence WHERE Action = 'RemoveShortcuts'") -ne 'RemoveShortcuts') {
    throw 'The desktop shortcut must be an optional, MSI-owned feature.'
}
foreach ($page in 'Install','Update') {
    if ((Get-ECColumn "SELECT Property FROM Control WHERE Dialog_ = '$page' AND Type = 'CheckBox' AND Control_Next = 'Confirm'") -ne 'DesktopChoice' -or
        (Get-ECColumn "SELECT Event FROM ControlEvent WHERE Dialog_ = '$page' AND Control_ = 'Confirm' AND Ordering = 4") -ne 'EndDialog') {
        throw "Missing desktop choice on $page."
    }
}
$cleanup = @(Get-ECColumn "SELECT FileName FROM RemoveFile WHERE FileName IS NOT NULL AND Component_ = 'cmpClient' AND InstallMode = 2 AND DirProperty = 'INSTALLDIR'")
if (Compare-Object $cleanup @('config.ini','debug.log','DEBUGL~1.OLD|debug.log.old')) {
    throw 'Only application settings and logs may be cleaned at uninstall.'
}
$cabPath = Join-Path $work 'client.cab'
$bytes = (Get-Item -LiteralPath $cabPath).Length
$blob = Get-ECColumn "SELECT Data FROM _Streams WHERE Name='client.cab'" $bytes
$actual = Join-Path $work 'embedded.cab'
[IO.File]::WriteAllBytes($actual,[Text.Encoding]::Latin1.GetBytes($blob))
if ((Get-FileHash -LiteralPath $actual).Hash -ne (Get-FileHash -LiteralPath $cabPath).Hash) {
    throw 'Embedded CAB was corrupted.'
}
$check = Join-Path $work 'extracted'
New-Item -ItemType Directory -Path $check -Force | Out-Null
& "$env:SystemRoot\System32\expand.exe" '-F:*' $actual $check | Out-Null
if ($LASTEXITCODE) { throw 'Unable to verify embedded cabinet.' }
foreach ($key in $payload.Keys) {
    $inputFile = if ($key -eq 'Uninstaller') { Join-Path $work 'uninst.exe' } else { Join-Path $build $payload[$key][0] }
    $actualHash = (Get-FileHash -LiteralPath (Join-Path $check $key)).Hash
    if ((Get-FileHash -LiteralPath $inputFile).Hash -ne $actualHash) { throw "MSI payload mismatch for $key" }
}

$app = [IO.File]::ReadAllBytes((Join-Path $check 'Uninstaller'))
$componentId = Get-ECColumn "SELECT ComponentId FROM Component WHERE Component = 'cmpUninstaller'"
if (![Text.Encoding]::Unicode.GetString($app).Contains($componentId) -or
    ![Text.Encoding]::ASCII.GetString($app).Contains('MsiGetProductCodeW') -or
    ![Text.Encoding]::Unicode.GetString($app).Contains('msiexec.exe /x %ls')) {
    throw 'Uninstaller does not reference its registered component and interactive MSI removal.'
}

# Open an isolated package session ignoring the machine's installed-product
# state. Only resolve paths/feature costs. Do not execute installation actions.
$session = Invoke-ECMethod $installer OpenPackage @($msi,1)
try {
    if ((Get-ECProperty $session Property @('ProductName')) -ne 'UniConnect' -or
        (Get-ECProperty $session Property @('ProductVersion')) -ne $version -or
        (Get-ECProperty $session Property @('UpgradeCode')) -ne $upgrade) {
        throw 'Windows Installer could not verify product identity.'
    }
    foreach ($table in 'InstallExecuteSequence','InstallUISequence','LaunchCondition','ControlEvent') {
        foreach ($condition in (Get-ECColumn "SELECT Condition FROM $table WHERE Condition IS NOT NULL")) {
            if ((Invoke-ECMethod $session EvaluateCondition @($condition)) -eq 3) {
                throw "Invalid condition in $table ($condition)."
            }
        }
    }
    foreach ($action in 'CostInitialize','FileCost','CostFinalize') {
        if ((Invoke-ECMethod $session DoAction @($action)) -ne 1) { throw "Could not resolve package paths ($action)." }
    }
    foreach ($pair in 'ProgramFiles64Folder/INSTALLDIR','ProgramMenuFolder/menuDir') {
        $parent,$child = $pair.Split('/')
        $folder = Get-ECProperty $session TargetPath @($parent)
        if ((Get-ECProperty $session TargetPath @($child)) -ne ($folder+'UniConnect\')) {
            throw "Unexpected target folder ($child)."
        }
    }
    if ((Get-ECProperty $session FeatureRequestState @('Main')) -ne 3) {
        throw 'The client was not selected for local installation.'
    }
    # Replay both UI choices against the real feature in this isolated session.
    # Changing feature request state only computes the plan, never executes it.
    if ((Get-ECProperty $session FeatureRequestState @('Desktop')) -eq 3 -or
        (Get-ECProperty $session Property @('DesktopChoice'))) {
        throw 'Fresh installs should default to no desktop shortcut.'
    }
    foreach ($page in 'Install','Update') {
        $enabled = Get-ECColumn "SELECT Condition FROM ControlEvent WHERE Dialog_ = '$page' AND Control_ = 'Confirm' AND Event = 'AddLocal' AND Argument = 'Desktop' AND Ordering = 2"
        $disabled = Get-ECColumn "SELECT Condition FROM ControlEvent WHERE Dialog_ = '$page' AND Control_ = 'Confirm' AND Event = 'Remove' AND Argument = 'Desktop' AND Ordering = 3"
        if (!$enabled -or !$disabled -or (Invoke-ECMethod $session DoAction @('SelectDesktop')) -ne 1 -or
            (Invoke-ECMethod $session EvaluateCondition @($enabled)) -ne 1 -or
            (Invoke-ECMethod $session EvaluateCondition @($disabled)) -ne 0) { throw "Cannot select desktop shortcut on $page." }
        [void]$session.GetType().InvokeMember('FeatureRequestState','SetProperty',$null,$session,@('Desktop',3))
        if ((Invoke-ECMethod $session EvaluateCondition @('&Desktop = 3')) -ne 1 -or
            (Invoke-ECMethod $session EvaluateCondition @($disabled)) -ne 0) { throw "Desktop feature state mismatch on $page." }
        [void]$session.GetType().InvokeMember('Property','SetProperty',$null,$session,@('DesktopChoice',''))
        if ((Invoke-ECMethod $session EvaluateCondition @($disabled)) -ne 1 -or
            (Invoke-ECMethod $session EvaluateCondition @($enabled)) -ne 0) { throw "Cannot deselect desktop shortcut on $page." }
        [void]$session.GetType().InvokeMember('FeatureRequestState','SetProperty',$null,$session,@('Desktop',2))
        if ((Get-ECProperty $session FeatureRequestState @('Main')) -ne 3 -or
            (Get-ECProperty $session FeatureRequestState @('Desktop')) -ne 2) { throw "Removing the shortcut must keep Main on $page." }
    }
    # Simulate a folder change in the client session. Costing does not install
    # the product, register a key or create the target folder.
    $choice = Join-Path $work '自定义目录\UniConnect Client\'
    [void]$session.GetType().InvokeMember('TargetPath','SetProperty',$null,$session,@('INSTALLDIR',$choice.PSObject.BaseObject))
    if ((Get-ECProperty $session Property @('INSTALLDIR')) -ne $choice -or
        (Invoke-ECMethod $session DoAction @('SetInstallLocation')) -ne 1 -or
        (Get-ECProperty $session Property @('ARPINSTALLLOCATION')) -ne $choice) {
        throw 'Custom installation folder was not propagated to Windows Installer.'
    }
} finally { Close-ECObject $session }
