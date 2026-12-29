# Aegis · Clavis — for Claude

Windows 上的 Claude 专用出口保护器（C# / .NET 8）。

只让 Claude 相关的流量（Claude Desktop、Claude Code、专用 Firefox ESR 浏览器）经本机 `127.0.0.1:7901` 走一个固定的代理线路，其他应用照常直连。任何一环失效时宁可断网，也不让 Claude 流量直连出去（fail-closed）。

## 工作方式

- **自带中性内核与控制通道**：专用监听端口、保护组、Claude 域名与独占网段拒绝规则（自带内核运行时名为 `aeg-netcore.exe`，控制器使用随机命名管道 `aeg-ctl-<hex>` 与 256-bit Bearer Secret 鉴权；也支持接入 Clash Verge）。
- **Windows 防火墙**：按程序路径阻止 Claude 相关程序直连，并全局阻断 Anthropic 官方独占 IPv4/IPv6 网段。
- **NRPT**：让系统解析器不解析 Claude 核心域名与独占短链域名，防止非受保护程序误直连。
- **三端隔离分级与环境卫生体检**：专用浏览器（Firefox ESR，沙箱最高隔离，锁定代理/DNS/语言区域）；Claude Desktop（保留官方签名与原生沙箱，零注入，对齐时区与 `--lang`）；Claude Code（CLI 子会话自动剥离国内包管理镜像源变量，不改系统全局环境）。设置页提供全脱敏本机防关联体检与关闭态注册表代理残留清理。
- **启动前检查和运行中监控**：发现可能泄露的问题时自动隔离 Claude。

设计说明见 [DESIGN.md](DESIGN.md)，配置示例见 [examples/](examples/)，配置结构见 [schema/](schema/)。

## 目录

| 路径 | 内容 |
| --- | --- |
| `src/Aeg.Core` | 核心逻辑：配置、检查、策略、内核管理 |
| `src/Aeg.Launcher` | 启动器（WinForms + WebView2 网页界面） |
| `src/Aeg.Cli` | 命令行工具 `aeg.exe`（含需要管理员权限的操作） |
| `src/Aeg.Probe` | 出口与 DNS 探测 |
| `src/Aeg.Setup` | 安装程序 |
| `tests/` | 单元测试与 Mihomo 脚本测试 |
| `scripts/` | 打包、图标生成与故障测试脚本 |

## 构建

需要 .NET 8 SDK（Windows）。

```powershell
dotnet build
dotnet run --project tests/Aeg.Tests
```

脚本测试需要 Node.js：`node tests/script/run.js`。打包见 `scripts/build-release.ps1`（内核、Firefox、WebView2 等二进制不在仓库里，需要另行下载并校验）。

## 许可证

本项目源代码与文档采用 **MIT + NO CLAUDE License (`MITNC-1.0`, `LicenseRef-MITNC-1.0`)**，全文见 [LICENSE](LICENSE)（源可用许可证，非 OSI 开源许可证）。

打包发布时额外下载并随附的外部独立二进制组件（Mihomo 内核、Mozilla Firefox ESR、Microsoft Edge WebView2 等）不包含在本仓库中，分别适用其各自上游许可证。
