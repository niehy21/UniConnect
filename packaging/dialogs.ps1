# Native MSI dialogs, shown only in full-UI mode. The standard Apps & Features
# uninstaller and unattended msiexec commands use the same execution sequence.
Add-ECTable TextStyle 'TextStyle FaceName Size Color StyleBits' 's72 s32 i2 I4 I2' 1 @(
    'Normal;Microsoft YaHei UI;9;3153936;0',
    'Heading;Microsoft YaHei UI;13;10636061;1',
    'Detail;Microsoft YaHei UI;9;7761742;0'
)
$dialogs = @()
$controls = @()
$events = @()
$pages = @(
    @('Install','安装 UniConnect','将为本机所有用户安装 Windows x64 客户端，并在开始菜单中添加快捷方式。','安装位置','安装'),
    @('Update','更新 UniConnect','新版将替换现有客户端，保留本地设置和日志。','请先在系统托盘中退出正在运行的 UniConnect。','更新'),
    @('Maintain','维护 UniConnect','修复会重新安装程序文件，保留现有设置。','卸载会删除程序、已保存的账号和加密密码以及调试日志。','修复'),
    @('Uninstall','卸载 UniConnect','将移除客户端、开始菜单和桌面快捷方式、本地设置、已保存的密码和调试日志。','请先在系统托盘中退出正在运行的 UniConnect。','卸载'),
    @('Done','操作完成','UniConnect 安装程序已完成所选操作。','单击“完成”关闭安装程序。','完成'),
    @('Failed','操作未完成','请检查系统权限，并确认 UniConnect 已从托盘退出。','关闭安装程序后可以重试。','关闭')
)
foreach ($page in $pages) {
    $id,$title,$body,$detail,$button = $page
    $closed = $id -in 'Done','Failed'
    $cancel = if ($closed) { 'Confirm' } else { 'Cancel' }
    $default = if ($id -eq 'Uninstall') { 'Cancel' } else { 'Confirm' }
    $offerDesktop = $id -in 'Install','Update'
    $first = if ($id -eq 'Install') { 'PathLabel' } elseif ($offerDesktop) { 'DesktopCheck' } else { $default }
    $lineY = if ($closed) { 122 } elseif ($id -eq 'Install') { 149 } else { 169 }
    if ($offerDesktop) { $lineY += 25 }
    $buttonY = $lineY + 11
    $height = $lineY + 44
    $x = if ($closed) { 259 } else { 183 }
    $dialogs += "$id;50;50;346;$height;3;UniConnect · [ProductVersion];$first;$default;$cancel"
    $controls += @(
        "$id;Badge;Icon;18;15;27;27;3;;AppIcon;;",
        "$id;Heading;Text;53;18;277;22;3;;{\Heading}$title;;",
        "$id;Description;Text;19;55;308;31;3;;$body;;",
        "$id;Line;Line;0;$lineY;346;1;1;;;;",
        "$id;Confirm;PushButton;$x;$buttonY;68;21;3;;$button;$cancel;"
    )
    if ($id -eq 'Install') {
        # CostFinalize has resolved INSTALLDIR before the first-install dialog.
        $controls += @(
            "Install;PathLabel;Text;19;92;308;16;3;;$detail;Path;",
            'Install;Path;PathEdit;19;112;232;21;3;INSTALLDIR;;Browse;',
            'Install;Browse;PushButton;259;112;68;21;3;;浏览…;DesktopCheck;'
        )
        $events += @(
            'Install;Browse;SpawnDialog;Browse;1;1',
            'Install;Confirm;SetTargetPath;INSTALLDIR;1;1'
        )
    } else {
        $controls += "$id;Detail;Text;19;92;308;24;3;;{\Detail}$detail;;"
        if (!$closed) {
            # NoPrefix + NoWrap preserve ampersands and elide long paths.
            $controls += @(
                "$id;PathLabel;Text;19;123;308;16;3;;当前安装位置;;",
                "$id;Path;Text;19;142;308;17;393219;;[INSTALLDIR];;"
            )
        }
    }
    if ($offerDesktop) {
        $checkY = $lineY - 26
        $controls += "$id;DesktopCheck;CheckBox;19;$checkY;308;17;3;DesktopChoice;为所有用户创建桌面快捷方式;Confirm;"
        # Commit feature state after path validation and before closing the dialog.
        $events += @(
            "$id;Confirm;AddLocal;Desktop;DesktopChoice AND NOT (&Desktop = 3);2",
            "$id;Confirm;Remove;Desktop;NOT DesktopChoice AND &Desktop = 3;3"
        )
    }
    if (!$closed) {
        $next = if ($id -eq 'Maintain') { 'Delete' } elseif ($offerDesktop) { $first } else { 'Confirm' }
        $controls += "$id;Cancel;PushButton;259;$buttonY;68;21;3;;取消;$next;"
        $events += "$id;Cancel;EndDialog;Exit;1;1"
    }
    if ($id -eq 'Maintain') {
        $controls += "$id;Delete;PushButton;19;$buttonY;68;21;3;;卸载;Confirm;"
        $events += @('Maintain;Confirm;[REINSTALL];ALL;1;1', 'Maintain;Delete;[REMOVE];ALL;1;1',
                     'Maintain;Delete;EndDialog;Return;1;2')
    }
    $events += "$id;Confirm;EndDialog;Return;1;4"
}

# All three folder controls share INSTALLDIR directly. Reset restores its value
# at the time SpawnDialog ran, including any edits already made on Install.
$dialogs += 'Browse;50;50;346;278;3;选择 UniConnect 安装位置;FolderLabel;Confirm;Cancel'
$controls += @(
    'Browse;FolderLabel;Text;19;13;308;16;3;;查找范围;Folders;',
    # Fixed and removable volumes. Height includes the expanded drop-down.
    'Browse;Folders;DirectoryCombo;19;33;173;85;196611;INSTALLDIR;;Up;',
    'Browse;Up;PushButton;199;32;52;21;3;;上一级;NewFolder;',
    'Browse;NewFolder;PushButton;259;32;68;21;3;;新建文件夹;List;',
    'Browse;List;DirectoryList;19;61;308;114;7;INSTALLDIR;文件夹列表;PathLabel;',
    'Browse;PathLabel;Text;19;182;308;16;3;;安装位置;Path;',
    'Browse;Path;PathEdit;19;202;308;21;3;INSTALLDIR;;Open;',
    'Browse;Line;Line;0;234;346;1;1;;;;',
    'Browse;Open;PushButton;19;245;68;21;3;;打开;Confirm;',
    'Browse;Confirm;PushButton;183;245;68;21;3;;确定;Cancel;',
    'Browse;Cancel;PushButton;259;245;68;21;3;;取消;FolderLabel;'
)
$events += @(
    'Browse;Up;DirectoryListUp;0;1;1',
    'Browse;NewFolder;DirectoryListNew;0;1;1',
    'Browse;Open;DirectoryListOpen;0;1;1',
    'Browse;Confirm;SetTargetPath;INSTALLDIR;1;1',
    'Browse;Confirm;EndDialog;Return;1;2',
    'Browse;Cancel;Reset;0;1;1',
    'Browse;Cancel;EndDialog;Return;1;2'
)
Add-ECTable CheckBox 'Property Value' 's72 S64' 1 @('DesktopChoice;1')
Add-ECTable UIText 'Key Text' 's72 L255' 1 @('NewFolder;UNICON~1|UniConnect')
Add-ECTable Dialog 'Dialog HCentering VCentering Width Height Attributes Title Control_First Control_Default Control_Cancel' 's72 i2 i2 i2 i2 I4 L128 s50 S50 S50' 1 $dialogs
Add-ECTable Control 'Dialog_ Control Type X Y Width Height Attributes Property Text Control_Next Help' 's72 s50 s20 i2 i2 i2 i2 I4 S50 L0 S50 L50' 2 $controls
Add-ECTable ControlEvent 'Dialog_ Control_ Event Argument Condition Ordering' 's72 s50 s50 l255 S255 I2' 5 $events
Add-ECTable EventMapping 'Dialog_ Control_ Event Attribute' 's72 s50 s50 s50' 3 @('Browse;Folders;IgnoreChange;IgnoreChange')
Add-ECTable InstallUISequence 'Action Condition Sequence' 's72 S255 I2' 1 ($costing + @(
    'SelectDesktop;UILevel = 5 AND NOT Installed AND &Desktop = 3;1200',
    'Install;UILevel = 5 AND NOT Installed AND NOT UCREPLACE;1210',
    'Update;UILevel = 5 AND NOT Installed AND UCREPLACE;1220',
    'Maintain;UILevel = 5 AND Installed AND NOT REMOVE AND NOT REINSTALL;1230',
    'Uninstall;UILevel = 5 AND Installed AND REMOVE~="ALL";1240',
    'ExecuteAction;;1300', 'Done;UILevel = 5;-1', 'Failed;UILevel = 5;-3'
))
