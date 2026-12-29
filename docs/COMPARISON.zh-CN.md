# Aegis · Clavis 同类项目对照与取舍

核对日期：2026-12-03。基线：W62（`d914da5`）。对照 **33 个独立项目**，分为五类；不是 33 款都能替代 Aegis。依据项目的官方文档、仓库、源码或版本资产；未安装竞品，未在真实流量上做故障测试。未核实的行为写作「未证实」，不等同于不支持。不复制竞品代码、界面素材或二进制。

## 1. Windows 防护（5）

| 项目 | 可借鉴 | Aegis 不采用或不承诺 |
| --- | --- | --- |
| [simplewall](https://github.com/henrypp/simplewall#faq) · GPL-3.0 | WFP 默认阻止与应用例外；永久、临时规则语义清楚。Windows 7 SP1+。 | 不做全机应用白名单。退出后已有规则仍在，不等于新版本程序路径已受保护。 |
| [TinyWall](https://tinywall.pados.hu/faq.php) · [GPLv3](https://github.com/pylorak/TinyWall#license) | Windows 10 21H2+/11；已安装内核规则可独立于界面和服务执行。 | 新规则、超时规则与子进程继承仍依赖服务。不能把静态规则持久等同于运行监控在线。 |
| [Fort Firewall](https://github.com/tnodir/fort/wiki/Fort-Firewall-User-Guide) · [GPL-3.0](https://github.com/tnodir/fort) | 支持路径、父进程、服务名和启动期阻断。 | 默认 Auto-Learn 放行新程序，默认不筛选 LAN。Windows 10+ 的 HVCI 要求不适合 Aegis；本项目不会要求关闭内存完整性。 |
| [Portmaster](https://github.com/safing/portmaster) · GPL-3.0 | Windows/Linux；应用分组、按应用和终点归因。[设置](https://docs.safing.io/portmaster/settings) | 无其它规则时网络后备 Allow；Windows 正常关停或重启会撤除集成。SPN 的断线阻断不是普通全机失效保证。[FAQ](https://docs.safing.io/portmaster/faq) |
| [Malwarebytes Windows Firewall Control](https://www.binisoft.org/wfc) · [专有许可](https://www.binisoft.org/eula) | Windows/Server，利用原生防火墙，有明确的未命中处理模式与出向提示。 | 本身不是独立过滤器；不能把恢复卸载前设置等同于安全重新放行。 |

**取舍：**保留原生防火墙和现有锁序，不增加内核驱动。区分「规则上次核对通过」「监控现时有效」「证据不足或已隔离」；先修正错误显示和记录，再以隔离 Windows 验证规则字段变化。参照 [Microsoft Windows 防火墙规则](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules)。

## 2. 引擎与 DNS（6）

| 项目 | 可核实机制 | 对 Aegis 的启示 |
| --- | --- | --- |
| [Mihomo v1.19.33](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.33) · [GPL-3.0](https://github.com/MetaCubeX/mihomo/blob/v1.19.33/LICENSE) | Aegis 固定版[组解析器](https://raw.githubusercontent.com/MetaCubeX/mihomo/v1.19.33/adapter/outboundgroup/parser.go)未设置 `empty-fallback` 时使用 `COMPATIBLE`；[引擎文档](https://wiki.metacubex.one/en/config/proxies/built-in/)说明该内置出口是直连。 | 不能用当前非空组的结果证明未来空组会拒绝；对自带内核的两级保护组显式配置 `REJECT`。 |
| [Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev) · GPL-3.0 | Windows 有正式发布；[配置扩展](https://www.clashverge.dev/guide/extend.html)说明 v2.5.5 起各层 `dns`/`hosts` 整块替换。 | 不能从某段订阅或扩展脚本推断运行 DNS。继续核验实际运行配置，不给不明版本的外部内核新增字段。 |
| [sing-box](https://github.com/SagerNet/sing-box) · GPL-3.0-or-later | Windows 发布；[路由](https://sing-box.sagernet.org/configuration/route/)和 [DNS](https://sing-box.sagernet.org/configuration/dns/)的未设 `final` 会取首出站/首服务器。 | Windows [TUN strict_route](https://sing-box.sagernet.org/configuration/inbound/tun/)可限制非 TUN 接口的 DNS；不等于指定程序的全出向或退出后仍被拦。 |
| [Xray-core](https://github.com/XTLS/Xray-core) · MPL-2.0 | Windows 发布；[路由](https://xtls.github.io/en/config/routing.html)无匹配走首出站；[Blackhole](https://xtls.github.io/en/config/outbounds/blackhole.html)必须显式选择。 | 拒绝应明确配置。保留单一已核验引擎和现有正负控制，不引入第二引擎的自动退回。 |
| [v2rayN](https://github.com/2dust/v2rayN) · GPL-3.0 | Windows 多内核 GUI；[DNS 文档](https://github.com/2dust/v2rayN/wiki/Description-of-some-ui)说明不同内核选项不能简单等同。 | 借鉴版本和来源标识，不把界面显示或同名选项当运行证据，不引入自动跨引擎回退。 |
| [Hiddify App](https://github.com/hiddify/hiddify-app/releases/tag/v5.9.15) · [GPL-3.0](https://github.com/hiddify/hiddify-app/blob/v5.9.15/LICENSE.md) | Windows 发布；[区分 DNS 与引导](https://hiddify.com/app/DNS-and-TLS-tricks-in-Hiddify-app/)，[桌面进程分流](https://hiddify.com/app/Per-app-routing-in-Hiddify-app/)依赖 TUN，并有[多服务器平衡](https://hiddify.com/app/Default-proxy-and-Balancer-in-Hiddify-app/)。 | 保留目标 DNS 与引导路径分别核验；不采用全局 TUN、多出口均衡或系统 DNS 接管。 |

## 3. Claude Code 会话与项目界面（8）

| 项目 | 值得借鉴 | 边界 |
| --- | --- | --- |
| [Opcode（原 Claudia）](https://github.com/winfunc/opcode) · AGPL-3.0 | 本地历史、续聊、检查点；有 Windows 构建说明。 | 未确认 Windows 安装包；[源码](https://github.com/winfunc/opcode/blob/main/src/lib/analytics/index.ts)有获同意后启用的分析能力，不能笼统说「无遥测」。不复制全目录快照。 |
| [CloudCLI UI](https://github.com/siteboon/claudecodeui) · AGPL-3.0-or-later（附条款） | 回看/续聊、树和终端，Windows 桌面伴侣。 | 支持监听 LAN 和托管；Aegis 不开新监听、不接云端会话、不用受管终端代替进程防护。 |
| [Claude Code Transcripts](https://github.com/simonw/claude-code-transcripts) · Apache-2.0 | JSONL 到分页文档；[发布](https://github.com/simonw/claude-code-transcripts/releases)含 Windows CI。 | 还支持账号 Web 数据和 Gist 外发；不默认导出历史，也不作登录探测。 |
| [Vibe Kanban](https://github.com/BloopAI/vibe-kanban) · Apache-2.0 | 工作区和 [Git 变更清单](https://vibekanban.com/docs/workspaces/changes)；[版本发布](https://github.com/BloopAI/vibe-kanban/releases/tag/v0.1.47.1795936102)有 Windows 资产并移除官方托管登录。 | 不将 Git diff 当完整会话审计；不引入新的服务、远程控制或工作区编排。 |
| [Session Archive](https://github.com/desmati/session-archive) · MIT | Windows，本地 SQLite 搜索、分页和文件元数据。 | 可复制整个档案；本机数据库同样敏感。当前选择不建正文数据库、不监听、不做整库复制。 |
| [cc-session](https://github.com/cc-deck/cc-session) · MIT | 先用项目/标题过滤，随后按需深搜，支持按原目录续聊。 | Windows 安装未证实。Aegis 只筛当前已加载列表，不搜索未选择正文。 |
| [resume-tree](https://github.com/RYU-TOMI/resume-tree) · MIT | Windows PowerShell，增量索引与项目分组。 | 缓存、剪贴板和部分 CDN 资源超出 Aegis 私密和 CSP 边界，不采用。 |
| [Sessions Viewer](https://github.com/jerrywu001/cc-sessions-viewer) · MIT | Windows x64；分项目、看差异、终端续聊。 | [隐私说明](https://sessions-viewer.js-bridge.com/guide/privacy)区分本地与更新、价格、额度外联。Aegis 不查账户令牌、外部额度或真实文件历史。 |

官方 [CLI 参数](https://code.claude.com/docs/en/cli-reference#cli-flags)和[会话说明](https://code.claude.com/docs/en/sessions#resume-a-running-background-session)是行为基线：UUID 可能跨项目搜索，运行中的后台会话可能转为附着。不能把工作目录等同于范围证明，也不把附着到旧进程当作新受保护进程。

## 4. 用量口径（7）

| 项目 | 能力 | 对 Aegis 的取舍 |
| --- | --- | --- |
| [ccusage](https://github.com/ccusage/ccusage) · MIT | 跨平台 CLI，项目、日、会话；[去重源码](https://github.com/ccusage/ccusage/blob/main/rust/adapters/claude/src/dedupe.rs)择更完整的响应记录，[分块](https://ccusage.com/guide/blocks-reports)按日志估计。 | 可研究单响应校正与对照基准；不能把 5 小时日志分块当真实配额。 |
| [Claude Code Usage Monitor](https://github.com/Maciek-roboblog/Claude-Code-Usage-Monitor) · MIT | Windows/macOS/Linux，多个来源、模型/日/项目，可区分估计和新鲜读数。 | 借鉴带来源和时间的标签；不为回退获取额外账号数据。 |
| [ClaudeCodeUsage（VS Code）](https://github.com/ClaudeCodeUsage/ClaudeCodeUsage) · MIT | 增量索引，项目×日与小时钻取。 | [本地数据说明](https://github.com/ClaudeCodeUsage/ClaudeCodeUsage/blob/main/LOCAL-DATA.md)披露可选额度功能用 OAuth 且可能写回凭据；不引入。 |
| [Local Agent Usage](https://github.com/pierrebelin/claude-code-token-usage) · MIT | Python CLI，本机项目/会话和工具归属；可在线更新价表。 | 保留项目归因和未知价格标注；不新增价格网络请求，各系统运行实测未核。 |
| [yanowo Usage Monitor](https://github.com/yanowo/usage-monitor) · [MIT](https://github.com/yanowo/usage-monitor/blob/main/LICENSE) | Windows/macOS，Claude 额度可读官方 statusline，未见项目级订阅历史。 | 若将来可选展示官方本机读数，只取白名单数值与观察时间，缺失不自动联网。 |
| [ohugonnot statusline](https://github.com/ohugonnot/claude-code-statusline) · MIT | Windows/Git Bash 等，优先本地 stdin，部分功能使用 OAuth 回退；有限尾读。 | 借鉴有界尾读，放弃未公开 API 和令牌访问。 |
| [Claude Usage Tracker](https://github.com/vampik33/claude-usage-tracker) · MIT（仓库自述） | Windows/macOS/Linux 托盘，重点是 5 小时和周额度。 | 可访问/刷新 CLI 凭据；不引入账户轮询，也不与本机项目统计混称。 |

[官方 API 价表](https://platform.claude.com/docs/en/about-claude/pricing)不等于账单。[官方 statusline](https://code.claude.com/docs/en/statusline#rate-limit-usage)字段可能缺失或过期。Aegis 当前给出本机 JSONL 的近 5 小时估算、日热力图和项目统计；不推断订阅余量。后续应先用合成数据量化冷/热扫描、局部更新和替换，再决定是否引入更复杂的索引。

## 5. 本地 MCP 与 Skills（7）

| 项目 | 值得借鉴 | 边界 |
| --- | --- | --- |
| [CC Switch](https://github.com/farion1231/cc-switch) · MIT | Windows MSI/便携；有配置预览、备份和预设。 | 可选同步和多供应商路由并非本项目目标；同名面板不代表操作的是 Desktop MCP。 |
| [MCP Manager（xjeway）](https://github.com/xjeway/mcp-manager) · MIT | Windows x64/ARM64，双客户端，按范围预览和回滚。 | 未从 README 证实原子性或密钥加密，不批量覆盖所有客户端。 |
| [MCPM](https://github.com/pathintegral-institute/mcpm.sh) · MIT | CLI/注册表，profiles 标识清楚。 | Windows 有兼容修正但未证实原生端到端；不采用隧道、共享服务器或启动探测。 |
| [mcpx](https://github.com/IrfanSadiqRahat/mcpx) · MIT | CLI 多客户端同步、快照、检查标签；文档列 Windows Desktop 路径。 | 探测会运行或连接、备份原子性和加密未证实；Aegis 的刷新不启动服务。 |
| [MCP Inspector](https://modelcontextprotocol.io/docs/tools/inspector) · [混合许可](https://github.com/modelcontextprotocol/inspector#license) | 官方 Web/CLI/TUI 协议验证，适合隔离测试。 | 会执行 stdio 或访问远端，密钥链不支持时存在未加密回退，不用于自动检查。 |
| [MCPB](https://github.com/modelcontextprotocol/mcpb) · Apache-2.0／既有部分 MIT | Windows/macOS Desktop 扩展打包；[清单](https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md)区分敏感输入。 | 安装包可包含可执行文件；包验证不能保证出向路径，也不是普通 JSON 的开关。 |
| [Vercel Skills](https://github.com/vercel-labs/skills) · MIT | 全局/项目范围、锁文件内容哈希。 | [Windows 安装实现](https://github.com/vercel-labs/skills/blob/main/src/installer.ts)可用 junction；Aegis 不降低重解析点校验，也不增加远程安装、同步或遥测。 |

对 Desktop 使用[标准配置文件口径](https://py.sdk.modelcontextprotocol.io/get-started/real-host/)，不能靠文件位置猜测 MSIX 实际读取范围。对个人普通 Skills 使用[文档化设置](https://code.claude.com/docs/en/skills#override-skill-visibility-from-settings)，还原本工具变更前状态。Code MCP 的[按项目停用](https://code.claude.com/docs/en/mcp#disable-a-server-without-removing-it)不是全局字段；不通过编辑账户状态文件推断有效开关。

## 6. 桌面环境工作台与附加软件隔离对照（1）

补充核对日期：2026-12-29。针对 Windows 下的 **Claude Desktop（附加软件 / Electron 桌面端）** 隔离路线，审阅 [Envara（境舱）v1.3.3](https://github.com/ByZain/Envara)（MIT，源码规模约 812 个自有文件 / 12.18 MB，含 `third_party/browseforge` 138 个文件 / 1.20 MB）公开仓库的 `README.md`、`docs/capability-matrix.md`、`docs/user-guide.md` 及 `native/windows-privacy-hook/*.cpp` 后，按真实边界整理如下（未安装运行，未做真机封号对照）：

| 维度 | Envara v1.3.3（附加软件路线） | Aegis · Clavis（Desktop 路线） |
| --- | --- | --- |
| **进程完整性与沙箱** | 强制给受管 Chromium/Electron 传递 `--no-sandbox`（关闭内部渲染器沙箱），重定向 `UserData`/`Home`/`Cache`/`Temp`，并在 `CreateProcessW` 创建子进程时挂起注入用户态 `EnvaraPrivacyHook.dll` 改写模块 IAT（含 `link_hooks.cpp` 劫持 `ShellExecute*`）。 | **保持官方完整签名二进制与 Electron 原生沙箱开启，零 DLL 注入、零 IAT 篡改**，默认保留官方 `userData` 目录；OAuth 回调经首页「粘贴登录链接」与专用浏览器完成。 |
| **网络接管与分流** | Windows 启用用户态 Wintun 虚拟网卡（`EnvaraWinTunRouter`）+ Job Object + 动态 WFP（仅 IPv4 TCP 经认证 SOCKS5，阻断 UDP/IPv6），默认应用「中国大陆智能分流」（需手动切严格模式）。 | **零虚拟网卡**（`tun.enable = false`）；`--proxy-server=http://127.0.0.1:7901 --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp` + 持久化防火墙 `AEG-B4/B6`（非回环 IPv4/IPv6 全拦）+ `AEG-ANTHROPIC` 全局独占网段阻断 + 系统级 NRPT，**100% 全流量单出口，零分流双 IP 风险**。 |
| **面对原生硬件与环境采集** | 通过 IAT Hook 伪造约 25 个常规 Win32 API（注册表、网卡 MAC、WinHTTP 代理、语言/时区/计算机名、Wi-Fi），但未覆盖 TPM 2.0（`Tbsip_Submit_Command`）、`CPUID` 指令、SMBIOS/ACPI 固件表（`GetSystemFirmwareTable`）、磁盘/显卡硬件 ID、监听 TCP 端口表（`GetExtendedTcpTable`）及根证书枚举（`CertEnumCertificatesInStore`），也未隐藏 Wintun 虚拟网卡本身。 | 不做进程内虚假 API 欺骗；采取**真机时区门禁同步 + `--lang=<locale>` 对齐 + 自带内核/控制管道去 `mihomo` 特征（`aeg-netcore.exe` / `aeg-ctl-<hex>`）+ 全脱敏本机卫生体检与关闭态注册表代理残留清理 + 子进程剥离国内镜像源**，并在界面诚实标注三端真实隔离等级。 |
| **内嵌子进程与防误连** | 附加软件文档明确不承诺反作弊或硬件身份隐藏，受管会话会关闭嵌套沙箱。 | `DesktopUpdateClassifier` 校验 MSIX/Squirrel 主程序与内嵌 `Claude-Data\...\claude.exe` 代码签名及防火墙覆盖，启动环境同步注入 `HTTPS_PROXY` 并临时剥离国内包管理镜像源变量。 |
| **代码体量与审计面** | 跨 Windows/macOS 双平台、3 种指纹浏览器适配与双套 Go 路由器，全仓约 1,077 个文件（折合 30 万行以上）。 | 聚焦 Windows + 单一已核验出口链路，自有代码 258 个生产文件约 5.6 万行（含测试共 364 个文件约 7.2 万行），结构紧凑便于独立审计。 |

**取舍：**在存在原生模块枚举自身已加载 DLL（如 `EnumProcessModules`）与检查非标 `userData` / 启动参数的客户端里，叠加 `--no-sandbox` 与未隐藏的用户态 Hook DLL 既拦不全底层硬件与端口采集，反而会主动引入「篡改 + 矛盾画像」风险。因此 Aegis 在 Claude Desktop 上坚持**零注入、零虚拟网卡、单出口硬封锁、环境卫生对齐**，并把高隔离/多账号需求诚实引导至具备浏览器物理内容沙箱的专用 Firefox ESR 或原生无 Desktop 设备采集模块的 Claude Code CLI。

## Aegis 的优势与边界

- 项目的区别是把**指定 Claude 客户端的固定 7901、受管工具 7903、Windows 防火墙、NRPT、DNS 负控制和闭门恢复**组合成一条工作流。不是说上表项目无法配置出同类策略，也不是全机防火墙的替代品。
- 静态策略、动态观测和端到端连通是不同证据。保持现有防火墙覆盖、NRPT 有效和子域冲突、路径重解析与锁序检查。未登记的子进程、共享运行时、容器、云连接器和所有管理员改动，不在保证内。MCP 子进程与云连接器可能各自出向。
- 已选择本地、有界、按需的交互，不开新的监听，不将会话、令牌或完整配置纳入日志和排障包；不引入多出口负载均衡、第三方中转、登录采集或额外探测。
- 继续区分「官方文档说明」「本项目生成配置/合成测试通过」与「隔离 Windows 用真实网络做过故障验证」。三者不能互换。
