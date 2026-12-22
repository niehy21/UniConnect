#requires -Version 7.0
# Build a self-contained x64 MSI with Windows' built-in installer and cabinet
# tools. Run after the release EXE and its license files have been built.
[CmdletBinding()]
param([string]$BuildDirectory)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$build = if ($BuildDirectory) { (Resolve-Path -LiteralPath $BuildDirectory).ProviderPath } else { Join-Path $root 'build' }
$work = Join-Path $build '.msi'
$version = '1.0.0'
# UniConnect has a separate install root and product family. Its upgrade and
# removal actions must never touch the previous client's files or settings.
$upgrade = '{3F9E0CA6-12F1-4F44-BFA1-E237F2E744BE}'
# A newly built MSI, including a rebuild of the same version, is a full upgrade.
# Keep the UpgradeCode and component IDs unchanged across releases.
$product = [guid]::NewGuid().ToString('B').ToUpperInvariant()
$package = [guid]::NewGuid().ToString('B').ToUpperInvariant()
$msi = Join-Path $work 'UniConnect-Setup-x64.msi'
$payload = [ordered]@{
    Client = @('UniConnect.exe','UNICON~1.EXE','{0092D383-09FB-4F4D-89EF-2CFCB1D1F493}')
    Uninstaller = @('uninst.exe','UNINST.EXE','{CA191295-3A08-4CC7-AA87-1F93929C0C31}')
    Lwip = @('lwIP-LICENSE.txt','LWIPLI~1.TXT','{D0431A84-8809-4B3B-BD38-811C7FCA260B}')
    Mbed = @('MbedTLS-LICENSE.txt','MBEDTL~1.TXT','{F5FE0914-640E-4AB5-84C0-8933BAC26F3B}')
    Wintun = @('Wintun-LICENSE.txt','WINTUN~1.TXT','{412E8507-34C6-49C7-8DAD-61979D76DF68}')
    Zlib = @('zlib-LICENSE.txt','ZLIBLI~1.TXT','{ED98D7ED-5582-4A85-8A2C-102620A94360}')
    UniVPN = @('UniVPN-LICENSE.txt','UNIVPN~1.TXT','{425D3F63-611A-4CB4-8F0A-CDFA1FC85E62}')
}

function Invoke-ECMethod($Object, [string]$Method, [object[]]$Parameters=@()) {
    # PowerShell wraps cmdlet outputs in PSObject. COM expects raw variants.
    for ($i=0; $i -lt $Parameters.Length; $i++) { $Parameters[$i] = $Parameters[$i].PSObject.BaseObject }
    $result = $Object.GetType().InvokeMember($Method,'InvokeMethod',$null,$Object,$Parameters)
    if ($null -ne $result) { $result }
}
function Get-ECProperty($Object, [string]$Property, [object[]]$Parameters=@()) {
    $Object.GetType().InvokeMember($Property,'GetProperty',$null,$Object,$Parameters)
}
function Close-ECObject($Object) {
    if ($null -ne $Object) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($Object) }
}

# Write native Windows Installer text archives. A semicolon separates columns
# in this source, including empty columns. The archive itself is tab-delimited.
function Add-ECTable([string]$Name,[string]$Columns,[string]$Types,[int]$Keys,[string[]]$Rows) {
    $names = $Columns.Split(' ')
    $schema = $Types.Split(' ')
    if ($names.Count -ne $schema.Count) { throw "Invalid column count in $Name" }
    $lines = @($names -join "`t"; $schema -join "`t"; (@($Name)+$names[0..($Keys-1)]) -join "`t")
    foreach ($line in $Rows) {
        $cells = $line -split ';', $names.Count
        if ($cells.Count -ne $names.Count) { throw "Invalid row in $Name ($line)" }
        $lines += $cells -join "`t"
    }
    [IO.File]::WriteAllLines((Join-Path $work "$Name.idt"), $lines, [Text.Encoding]::GetEncoding(936))
    try { Invoke-ECMethod $db Import @($work,"$Name.idt") }
    catch { throw "Could not import $Name.idt. $_" }
}
function Add-ECBlob([string]$Table,[string]$Name,[string]$Path) {
    $view = Invoke-ECMethod $db OpenView @("INSERT INTO $Table (Name, Data) VALUES ('$Name', ?)")
    $record = Invoke-ECMethod $installer CreateRecord @(1)
    try {
        Invoke-ECMethod $record SetStream @(1,$Path)
        Invoke-ECMethod $view Execute @($record)
        Invoke-ECMethod $view Close
    } finally { Close-ECObject $view; Close-ECObject $record }
}
function Get-ECColumn([string]$Sql,[int]$Bytes=0) {
    $view = Invoke-ECMethod $db OpenView @($Sql)
    try {
        Invoke-ECMethod $view Execute
        while ($null -ne ($row = Invoke-ECMethod $view Fetch)) {
            try {
                if ($Bytes) { Invoke-ECMethod $row ReadStream @(1,$Bytes,1) }
                else { Get-ECProperty $row StringData @(1) }
            } finally { Close-ECObject $row }
        }
        Invoke-ECMethod $view Close
    } finally { Close-ECObject $view }
}

New-Item -Path $work -ItemType Directory -Force | Out-Null
Push-Location -LiteralPath $work
$installer = $null
$db = $null
try {
    # Keep the native uninstall launcher inside MSI staging, out of portable builds.
    $assets = Join-Path $root 'src/assets'
    windres.exe -D UC_UNINSTALL -F pe-x86-64 -I "$assets" -I "$PSScriptRoot" -i "$assets/app.rc" -O coff -o uninst.o
    if ($LASTEXITCODE) { throw 'Could not build uninstall resources.' }
    g++.exe -std=c++17 -Oz -Wall -Wextra -Werror -DUNICODE -D_UNICODE -mwindows -static -s -fno-exceptions -fno-rtti `
        "$PSScriptRoot/uninstall.cpp" uninst.o -lmsi -luser32 -o uninst.exe
    if ($LASTEXITCODE) { throw 'Could not build the uninstall launcher.' }

    $files = @()
    $components = @()
    $features = @()
    $ddf = @('.OPTION EXPLICIT','.Set CabinetNameTemplate=client.cab','.Set DiskDirectoryTemplate=.',
             '.Set Cabinet=on','.Set Compress=on','.Set CompressionType=LZX','.Set CompressionMemory=21',
             '.Set MaxDiskSize=0','.Set MaxCabinetSize=0','.Set FolderSizeThreshold=0')
    foreach ($id in $payload.Keys) {
        $name, $short, $guid = $payload[$id]
        $source = if ($id -eq 'Uninstaller') { $name } else { "..\$name" }
        $src = Get-Item -LiteralPath $source
        $seq = $files.Count+1
        $native = $id -in 'Client','Uninstaller'
        $v = if ($native) { $src.VersionInfo.FileVersionRaw.ToString() } else { '' }
        if ($native -and ($v -ne "$version.0" -or $src.VersionInfo.ProductName -ne 'UniConnect' -or
                           $src.VersionInfo.OriginalFilename -ne $name)) {
            throw "Unexpected executable metadata for $name."
        }
        $fileName = if ($short -ieq $name) { $name } else { "$short|$name" }
        $files += "$id;cmp$id;$fileName;$($src.Length);$v;;512;$seq"
        $components += "cmp$id;$guid;INSTALLDIR;256;;$id"
        $features += "Main;cmp$id"
        $ddf += """$source"" $id"
    }
    # Let MSI track the optional shortcut as a feature. A folder key path
    # avoids creating a registry value solely for the shortcut.
    $components += 'cmpDesktop;{E219EC06-B94C-4BC0-8189-88F8682AED1F};INSTALLDIR;256;;'
    $features += 'Desktop;cmpDesktop'
    Set-Content -LiteralPath 'files.ddf' -Value $ddf -Encoding ascii
    & "$env:SystemRoot\System32\makecab.exe" /V0 /F files.ddf | Out-Null
    if ($LASTEXITCODE -or !(Test-Path -LiteralPath 'client.cab')) { throw 'Unable to create embedded cabinet.' }

    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = Invoke-ECMethod $installer OpenDatabase @($msi,3)
    [IO.File]::WriteAllText("$work\codepage.idt","`r`n`r`n936`t_ForceCodepage`r`n",[Text.Encoding]::ASCII)
    Invoke-ECMethod $db Import @($work,'codepage.idt')
    $summary = Get-ECProperty $db SummaryInformation @(20)
    try {
        $metadata = @{ 1=936; 2='Installation Database'; 3='UniConnect'; 4='UniConnect';
            5='Installer'; 7='x64;2052'; 9=$package; 14=500; 15=2; 18='UniConnect'; 19=2 }
        foreach ($id in $metadata.Keys) {
            [void]$summary.GetType().InvokeMember('Property','SetProperty',$null,$summary,@($id,$metadata[$id]))
        }
        Invoke-ECMethod $summary Persist
    } finally { Close-ECObject $summary }

    Add-ECTable Property 'Property Value' 's72 l0' 1 @(
        'ProductName;UniConnect', "ProductVersion;$version", 'ProductLanguage;2052',
        "ProductCode;$product", "UpgradeCode;$upgrade", 'Manufacturer;UniConnect',
        'ALLUSERS;1','INSTALLLEVEL;1','ARPNOMODIFY;1','ARPPRODUCTICON;App.ico','DefaultUIFont;Normal',
        'REINSTALLMODE;amus','SecureCustomProperties;UCREPLACE;UCNEWER;INSTALLDIR'
    )
    Add-ECTable Directory 'Directory Directory_Parent DefaultDir' 's72 S72 l255' 1 @(
        'TARGETDIR;;SourceDir','ProgramFiles64Folder;TARGETDIR;.',
        'INSTALLDIR;ProgramFiles64Folder;UNICON~1|UniConnect','ProgramMenuFolder;TARGETDIR;.',
        'menuDir;ProgramMenuFolder;UNICON~1|UniConnect','System64Folder;TARGETDIR;.','DesktopFolder;TARGETDIR;.'
    )
    Add-ECTable Feature 'Feature Feature_Parent Title Description Display Level Directory_ Attributes' 's38 S38 L64 L255 I2 i2 S72 i2' 1 @(
        'Main;;UniConnect;Windows x64;;1;INSTALLDIR;8',
        'Desktop;Main;桌面快捷方式;为所有用户创建桌面快捷方式;;2;;8'
    )
    Add-ECTable Component 'Component ComponentId Directory_ Attributes Condition KeyPath' 's72 S38 s72 i2 S255 S72' 1 $components
    Add-ECTable FeatureComponents 'Feature_ Component_' 's38 s72' 2 $features
    Add-ECTable CreateFolder 'Directory_ Component_' 's72 s72' 2 @('INSTALLDIR;cmpDesktop')
    # One machine-wide value, owned by the same 64-bit component as the EXE.
    # MSI removes the value and prunes the key only when it becomes empty.
    Add-ECTable Registry 'Registry Root Key Name Value Component_' 's72 i2 l255 L255 L0 s72' 1 @(
        'InstallPath;2;SOFTWARE\UniConnect;InstallDir;[INSTALLDIR];cmpClient'
    )
    # Read the REG_SZ from the native registry view before resolving folders.
    # AppSearch requires the Signature table even for a non-file lookup.
    Add-ECTable Signature 'Signature FileName MinVersion MaxVersion MinSize MaxSize MinDate MaxDate Languages' 's72 s255 S20 S20 I4 I4 I4 I4 S255' 1 @()
    Add-ECTable RegLocator 'Signature_ Root Key Name Type' 's72 i2 s255 S255 i2' 1 @(
        'ExistingDir;2;SOFTWARE\UniConnect;InstallDir;18'
    )
    Add-ECTable AppSearch 'Property Signature_' 's72 s72' 2 @('INSTALLDIR;ExistingDir')
    # Type 51 formats the location. Only commit a full uninstall (never
    # upgrade/repair) before removing the optional installed-client task.
    # Type 34 + commit + in-script + no impersonation + ignore missing task.
    Add-ECTable CustomAction 'Action Type Source Target' 's72 i2 S72 S0' 1 @(
        'SetInstallLocation;51;ARPINSTALLLOCATION;[INSTALLDIR]',
        'SelectDesktop;51;DesktopChoice;1',
        'RemoveLoginTask;3682;System64Folder;"[System64Folder]schtasks.exe" /Delete /TN "UniConnect Login (3F9E0CA6-12F1-4F44-BFA1-E237F2E744BE)" /F'
    )
    Add-ECTable File 'File Component_ FileName FileSize Version Language Attributes Sequence' 's72 s72 l255 i4 S72 S20 I2 i2' 1 $files
    Add-ECTable Media 'DiskId LastSequence DiskPrompt Cabinet VolumeLabel Source' 'i2 i4 L64 S255 S32 S72' 1 @(
        "1;$($files.Count);;#client.cab;;"
    )
    Add-ECBlob '_Streams' 'client.cab' "$work\client.cab"
    $icon = Join-Path $root 'src/assets/app.ico'
    Add-ECTable Icon 'Name Data' 's72 v0' 1 @()
    Add-ECBlob Icon App.ico $icon
    Add-ECTable Binary 'Name Data' 's72 v0' 1 @()
    Add-ECBlob Binary AppIcon $icon

    Add-ECTable Shortcut 'Shortcut Directory_ Name Component_ Target Arguments Description Hotkey Icon_ IconIndex ShowCmd WkDir' 's72 s72 l128 s72 s72 S255 L255 I2 S72 I2 I2 S72' 1 @(
        'App;menuDir;UNICON~1|UniConnect;cmpClient;[#Client];;UniConnect;;;;1;INSTALLDIR',
        'Uninstall;menuDir;UNINST~1|卸载 UniConnect;cmpUninstaller;[#Uninstaller];;卸载 UniConnect;;;;1;INSTALLDIR',
        'DesktopApp;DesktopFolder;UNICON~1|UniConnect;cmpDesktop;[#Client];;UniConnect;;;;1;INSTALLDIR'
    )
    # Tie cleanup to the same component as the program. InstallExecute below
    # registers its new client before retiring the previous product, keeping
    # the shared component in place during a major upgrade.
    Add-ECTable RemoveFile 'FileKey Component_ FileName DirProperty InstallMode' 's72 s72 L255 s72 i2' 1 @(
        'Config;cmpClient;config.ini;INSTALLDIR;2', 'Log;cmpClient;debug.log;INSTALLDIR;2',
        'PreviousLog;cmpClient;DEBUGL~1.OLD|debug.log.old;INSTALLDIR;2',
        'EmptyMenu;cmpClient;;menuDir;2', 'EmptyApp;cmpClient;;INSTALLDIR;2'
    )
    # Earlier builds numbered 1.2.x and 1.3.0 share this UpgradeCode. A
    # downgrade exception would also match future releases with those numbers.
    Add-ECTable Upgrade 'UpgradeCode VersionMin VersionMax Language Attributes Remove ActionProperty' 's38 S20 S20 S255 i4 S255 s72' 5 @(
        "$upgrade;;$version;;513;;UCREPLACE", "$upgrade;$version;;;2;;UCNEWER"
    )
    Add-ECTable LaunchCondition 'Condition Description' 's255 l255' 1 @(
        'Installed OR (VersionNT64 AND VersionNT >= 603);请使用 64 位 Windows 10 或更高版本。',
        'Installed OR NOT UCNEWER;已安装更高版本的 UniConnect。若要安装此版本，请先备份安装目录中的 config.ini，再卸载原版本。安装完成后可恢复该文件。'
    )

    $costing = @('FindRelatedProducts;;25','AppSearch;Installed OR UCREPLACE OR NOT INSTALLDIR;50',
                 'LaunchConditions;;100','ValidateProductID;;700',
                 'CostInitialize;;800','FileCost;;900','CostFinalize;;1000',
                 'MigrateFeatureStates;UCREPLACE AND NOT Installed;1050')
    Add-ECTable InstallExecuteSequence 'Action Condition Sequence' 's72 S255 I2' 1 ($costing + @(
        'SetInstallLocation;;1100','InstallValidate;;1400', 'InstallInitialize;;1500', 'ProcessComponents;;1600',
        'RemoveLoginTask;Installed AND REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE;1700',
        'UnpublishFeatures;;1800','RemoveRegistryValues;;2600','RemoveShortcuts;;3200','RemoveFiles;;3500',
        'RemoveFolders;;3600','CreateFolders;;3700','InstallFiles;;4000','CreateShortcuts;;4500',
        'WriteRegistryValues;;5000',
        'RegisterUser;;6000','RegisterProduct;;6100','PublishFeatures;;6300','PublishProduct;;6400',
        'InstallExecute;;6500','RemoveExistingProducts;UCREPLACE AND NOT Installed;6550','InstallFinalize;;6600'
    ))
    Add-ECTable AdminExecuteSequence 'Action Condition Sequence' 's72 S255 I2' 1 @(
        'CostInitialize;;800','FileCost;;900','CostFinalize;;1000','InstallValidate;;1400',
        'InstallInitialize;;1500','InstallAdminPackage;;3900','InstallFiles;;4000','InstallFinalize;;6600'
    )
    Add-ECTable AdminUISequence 'Action Condition Sequence' 's72 S255 I2' 1 @(
        'CostInitialize;;800','FileCost;;900','CostFinalize;;1000','ExecuteAction;;1300'
    )
    Add-ECTable AdvtExecuteSequence 'Action Condition Sequence' 's72 S255 I2' 1 @(
        'CostInitialize;;800','CostFinalize;;1000','InstallValidate;;1400','InstallInitialize;;1500',
        'CreateShortcuts;;4500','RegisterUser;;6000','RegisterProduct;;6100',
        'PublishFeatures;;6300','PublishProduct;;6400','InstallFinalize;;6600'
    )
    . (Join-Path $PSScriptRoot 'dialogs.ps1')
    Invoke-ECMethod $db Commit
    Close-ECObject $db
    $db = Invoke-ECMethod $installer OpenDatabase @($msi,0)
    . (Join-Path $PSScriptRoot 'verify.ps1')
    Close-ECObject $db
    $db = $null
    $output = Join-Path $build 'UniConnect-Setup-x64.msi'
    Copy-Item -LiteralPath $msi -Destination $output -Force
    Get-Item -LiteralPath $output | Select-Object FullName,Length
} finally {
    Close-ECObject $db
    Close-ECObject $installer
    Pop-Location
}
