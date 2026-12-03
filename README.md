# Aegis · Clavis — for Claude

Windows 上的 Claude 专用出口保护器（C# / .NET 8）。

只让 Claude 相关的流量（Claude Desktop、Claude Code、专用 Firefox ESR 浏览器）经本机 `127.0.0.1:7901` 走一个固定的代理线路，其他应用照常直连。任何一环失效时宁可断网，也不让 Claude 流量直连出去（fail-closed）。

## 工作方式

- **Mihomo 内核配置**：专用监听端口、保护组、Claude 域名拒绝规则（自带内核，或接入 Clash Verge）。
- **Windows 防火墙**：按程序路径阻止 Claude 相关程序直连。
- **NRPT**：让系统解析器不解析 Claude 域名。
- **专用浏览器**：锁定代理、DNS 和隐私相关策略的 Firefox ESR。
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
