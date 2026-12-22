# UniConnect v1.0.0

[macOS 构建与使用](docs/macos.md) · [Windows 安装与使用](docs/windows.md)

macOS 版面向 macOS 13 及以上，使用原生 AppKit 和 C++。运行 `bash Build.command` 可按本机架构构建并测试。系统隧道通过 macOS 管理员授权使用临时网络组件，无需 Apple 开发者证书。独立 SOCKS5 不需要管理员权限。

## Windows 版

Windows 10/11 x64 的原生 C++17 客户端，支持 EasyConnect 和 UniVPN 同时在线。每个标签保存一个 VPN 连接，可分别选择 TUN 虚拟网卡或 SOCKS5 本地代理。

[使用说明](docs/windows.md) · [EasyConnect](docs/windows-login.png) · [UniVPN](docs/windows-univpn.png) · [添加连接](docs/windows-add.png) · [设置页](docs/windows-settings.png)

## 安装与运行

- **安装版** 运行 `build/UniConnect-Setup-x64.msi`，选择安装目录，可勾选「为所有用户创建桌面快捷方式」。安装后从开始菜单或桌面启动。运行安装目录中的 `uninst.exe` 可打开卸载确认窗口。
- **便携版** 解压 `build/UniConnect-Windows-x64.zip`，运行 `UniConnect.exe`。保留随包的第三方许可证。

两种版本启动时都请求管理员权限。配置和调试日志位于 EXE 所在目录。请从可信目录运行程序，避免将 `config.ini` 和日志分享给其他人。

「设置」中可以分别开启「开机自动启动」和「打开软件时自动连接所有已保存的连接」，两项默认关闭。需要开机启动时，建议使用默认安装目录。详见[启动和自动连接](docs/windows.md#启动和自动连接)。

如果 Windows 无法验证网关证书，请先向管理员核对 SHA-256 指纹。EasyConnect 和 UniVPN 会把你确认过的指纹保存在 `config.ini`，同目录下连接相同网关的标签可共用。证书变更时需要重新确认。详见[证书记录及清除方法](docs/windows.md#设置和本地文件)。

## 同时连接多个 VPN

先在一个标签点击「连接」，再切换到另一个标签连接。点「＋」可按名称和 VPN 类型添加更多连接。「管理」列出所有连接，可切换或编辑。关闭窗口默认保留全部连接，托盘菜单可以单独断开。

- **EasyConnect** 从网关读取资源列表，支持短信和动态口令。
- **UniVPN** 自动识别旧版 CSWM 和 NEM v1，读取网关提供的 IPv4 路由。暂不支持 UniVPN 多因素认证。
- 两种类型使用同一登录界面。新连接的端口留空，请填写网关实际端口。「内网 IP 或网段」在登录后自动显示，可复制。每条连接独立[调整隧道 MTU](docs/windows.md#自适应-mtu)。
- 多条 TUN 连接的目标网段和虚拟 IP 需要互不冲突。地址重叠时，可把相应连接设为独立 SOCKS5 模式，并让应用使用各自的本地代理端口。

## 编译

使用 Windows x64、PowerShell 7、支持 C++17 和 `-Oz` 的 x64 MinGW-w64 工具链。将 `gcc.exe`、`g++.exe` 和 `windres.exe` 加到 PATH。脚本还会调用 Windows 自带的 `curl.exe`、`tar.exe`、`makecab.exe`、`expand.exe` 和 Windows Installer。

```powershell
.\build-windows.ps1 -Test -TestUI
```

- `-Test` 运行单元测试和本地模拟网关测试，覆盖代理、模拟虚拟网卡、登录后失败、注销、超时、UniVPN 心跳和重连、并发连接与路由冲突。测试服务器及测试密钥单独编译。
- `-TestUI` 使用独立的隐藏窗口、临时 INI 和虚构账号，检查界面和密码保存。
- `-VersionedExe` 给 EXE 文件名添加版本号，以免覆盖正在运行的程序。安装包和 ZIP 内仍使用原文件名。
- `-SkipInstaller` 只生成 EXE 和便携 ZIP。已有 EXE 及许可证时，可用 `.\packaging\build-msi.ps1` 单独编译卸载入口并生成 MSI。
- `-Archives` 指定离线归档目录，包含 `wintun.zip`、`lwip.tar.gz`、`zlib.tar.gz` 和 `mbedtls.tar.gz`。首次联网构建会下载并校验 SHA-256。

MSI 打包时验证默认和自定义目录、安装路径的注册表项、桌面快捷方式的选中与取消、卸载入口、清理规则和内嵌文件哈希。构建过程不安装程序、不创建真实网卡或启动任务。

## 代码

- `src/ui_windows.cpp` 和 `src/cpp/settings.hpp` 实现窗口、托盘、配置和密码记忆。
- `src/cpp` 实现 HTTPS 登录和注销、资源匹配、会话管理、TCP 代理及数据隧道。
- `src/tun_windows.cpp` 负责网卡和临时路由。
- `packaging` 生成中文 Windows Installer 安装包。

UniVPN 实现参考 [Bruce-lhq/univpn-connect](https://github.com/Bruce-lhq/univpn-connect/blob/main/docs/protocol.md) 和 [NixaVulpi/UniSpoke](https://github.com/NixaVulpi/UniSpoke/blob/8386e2fcd106c15b37fcf67b2ea5bd8c13ad87cb/docs/protocol.md) 的协议说明，相关 [MIT 许可证](src/licenses/UniVPN-LICENSE.txt) 随包提供。客户端不需要 Python 或 OpenConnect。

依赖 [Wintun](https://www.wintun.net/)、[lwIP](https://github.com/lwip-tcpip/lwip)、[Mbed TLS](https://github.com/Mbed-TLS/mbedtls) 和 [zlib](https://zlib.net/)。依赖版本及归档校验值在 `build-windows.ps1` 中固定。
