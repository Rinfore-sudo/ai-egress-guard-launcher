# AI Egress Guard Launcher 设计思路与流程

> 状态：设计稿 v0.3（2026-11-01），D1～D8 已全部确认；已并入第一轮本机只读勘察结论（见 16 节）。**v2 起部分内容已被取代，先读下面的"v2 变更摘要"。**
> 方法来源：GaryFigno/ai-egress-dns-guard（skill：SKILL.md、references/routing-and-dns.md、references/verification.md、references/privacy-and-sharing.md）
> 目标平台：Windows 10/11 x64，Mihomo 内核（Clash Verge Rev 等客户端），Claude Desktop / Claude Code

---

## v2 变更摘要（2026-11-02，W8 补记；与正文冲突时以本节和 PLAN-v2.md 为准）

本文是 v0.3 原始设计。正文保留当时的推理，下列几处已被 PLAN-v2 和后续实测取代：

| 主题 | v0.3 正文 | 现行做法 | 详见 |
| --- | --- | --- | --- |
| 流量模型 | 受保护进程走专用监听器，系统 DNS 经 NRPT 定向到 Mihomo、再经保护组加密解析 | 只有 Claude（Desktop、Code、专用浏览器）走 `127.0.0.1:7901 → AEG-PROTECTED → AEG-PINNED-EGRESS → 固定节点`；其他应用一律直连。Claude 域名在本机**拒绝解析**（NRPT → Mihomo `rcode://refused`），并在 Clash 规则里排在最前面 REJECT，普通应用无论直连还是经 Clash 普通端口都碰不到 Claude（PF-25） | PLAN-v2 第 1、3.2 节 |
| 配置写入 | 手写 merge / groups 模板 | 启动器生成订阅绑定的增强脚本（`ClashProvisioner`），重启 Verge 生效；改模式、改代理组选择时同步写回 Verge 自己的 `config.yaml` / `profiles.yaml` | PLAN-v2 3.2、IMPLEMENTATION W6/W7 |
| PF-11 判定 | 出口 IP 必须等于 `expected`；探测站不可用即拒绝启动 | 先测节点：**节点不通**才阻止启动（先按候选顺序自动切换）；**探测站不可用**只记"无法验证"、不阻止；出口按**运营商（ASN）+ 国家**判定（`egress.allowedAsns/allowedCountries`，经 7901 查 ipinfo），不符才阻止/隔离；未配置 ASN 规则时退回"每个节点一组已确认 IP"。用户已知悉"第三方标签作判定依据"的取舍 | PLAN-v2 3.4、4.5 |
| 探测端点（8.1） | `ping0.cc/ip` | ping0.cc 现在对程序请求返回验证码，改为 `api.ipify.org` / `ipinfo.io/ip`；ping0.cc 只供用户在浏览器里人工查看 IP 质量 | IMPLEMENTATION W2、W5 |
| 固定节点 | 单一节点，换节点手工改配置 | `mihomo.candidateEgress` 候选顺序；固定节点不通时自动切到第一个可用候选，组里始终只有一个节点 | PLAN-v2 3.4 |
| 维护模式 | 进程内开关 | 跨进程标记文件（上限 120 秒、结束后 10 秒尾巴），所有重启 Clash 的入口自动覆盖；判违规前再读一次标记 | IMPLEMENTATION 维护模式修正 |
| 新增检查 | — | PF-22 规则模式、PF-23 系统代理（仅提示）、PF-24 专用浏览器、PF-25 普通应用碰不到 Claude；RT-15 规则模式、RT-16 Claude 拒绝规则、RT-17 浏览器策略 | PLAN-v2 第 5、6 节 |
| 浏览器 | 不在范围 | 专用 Firefox ESR 副本，策略锁定代理到 7901、关 WebRTC、禁扩展，纳入防火墙保护 | PLAN-v2 第 2 节 |

---

## 0. 给实现 agent 的硬性约束（先读）

1. **仓库里不能有任何真实运行参数。** 节点名、出口 IP、订阅地址、控制器 secret、端口、用户目录、网卡标识，一律不写入代码、测试夹具、文档或提交历史。全部在运行时从本机读取，或从仓库外的本地配置读取（见第 6 节）。示例统一用占位符：`PINNED_EGRESS`、`<LISTENER_PORT>`、`<EXPECTED_EGRESS_IP>`。
2. **不准为了"让它跑通"放宽保护**：不能加直连兜底、不能关防火墙、不能关证书校验、不能接受身份不明的控制器响应。
3. **不准做反检测**：不注入、不改签名资源、不伪造指纹、不 hook 应用。本项目只管"流量走哪里、出问题时拒绝"，不管"让应用看不出有代理"。
4. **不能在用户正在使用的真实 Claude 会话上做故障测试**。故障测试必须用独立实例或隔离网络分区（见第 10 节）。
5. **结论措辞必须与证据范围一致**：只测了 Desktop，不能写"所有工具都不会直连"；只测了节点拒绝，不能写"代理退出也安全"。
6. 每个工作包完成时提交：变更说明 + 实测结果（通过 / 配置已验证 / 未测 / 存在缺口 四类）。

---

## 1. 目标与非目标

### 1.1 目标

| 编号 | 目标 |
| --- | --- |
| G1 | 启动前做门禁：路由、DNS、防火墙、出口探测不满足要求时，拒绝启动 Claude |
| G2 | 受保护进程在系统层默认只能连回环代理入口，其他出站一律被拒绝（静态 fail-closed） |
| G3 | 运行中监测配置漂移；不变量被破坏时按固定顺序隔离：先封堵、再断连接、最后停应用 |
| G4 | 代理、节点、DNS 任一故障时，受保护流量失败，不回落到直连或其他节点 |
| G5 | 每次启动、检查、隔离都留本地审计记录，可事后核对时间窗和影响范围 |

### 1.2 非目标（文档、UI 和报告中都要写明）

- 不保证账号不被封，也不保证服务端识别不出代理或出口网络类型。
- 不能撤回已经发出的请求、DNS 查询或 TLS 握手。
- 不隐藏"本机有代理"这件事：应用可以通过 `session.resolveProxy`、网卡枚举等正常 API 看到。
- 不防止持有管理员权限的用户自己绕过。它防的是"忘记开代理就启动"和"配置悄悄失效"。
- 不用 TUN 来保护受保护进程（理由见 3.2）。

---

## 2. 核心设计原则

1. **默认拒绝，而不是检测到再断开。** 拦截靠系统层策略，策略在任何流量产生之前就生效。运行时监控只负责发现配置漂移、触发隔离，本身不是拦截手段。
2. **唯一合法路径。** 受保护进程 → 回环上的专用监听器 → 固定出口组（成员只有 `PINNED_EGRESS`，外加 `REJECT`）→ 节点。其他路径在系统层根本不存在。
3. **策略持久化在系统层，启动器只是门禁和 UI。** 用户绕过启动器直接双击 Claude 图标，系统层规则照样生效，只是少了前置检查和运行时监控。
4. **隔离顺序固定**：封堵（含回环）→ 切 REJECT → 关闭现有连接 → 优雅停应用 → 核验 → 审计。顺序反了就会出现"关门时开窗"的问题。
5. **证据关联。** 判断"合规"要把 PID ↔ 系统 TCP 源端口 ↔ 控制器入站源端口 ↔ 代理链 ↔ 外部观测出口这几样串起来。只看组名称或一张出口截图不算数。
6. **检查对象是运行状态。** 读控制器 API 和防火墙 ActiveStore，不读订阅原文、不信"设置已保存"。

---

## 3. 总体架构

### 3.1 组件

```
┌──────────────────────── 用户会话 ────────────────────────┐
│  Launcher UI（托盘 + 状态窗口，普通权限）                  │
│    - 发起 Preflight / Launch / Stop / Reset               │
│    - 显示状态机状态、检查结果、审计摘要                    │
└──────────────┬───────────────────────────────────────────┘
               │ 命名管道（ACL：仅当前用户 + SYSTEM）
┌──────────────▼──────────── LocalSystem 服务 ──────────────┐
│  Guard Service                                            │
│   ├─ PolicyManager   防火墙规则集：武装 / 隔离 / 解除      │
│   ├─ PreflightRunner 启动前检查（PF-xx）                  │
│   ├─ RuntimeMonitor  运行时不变量（RT-xx），低频轮询 + 事件│
│   ├─ ProcessTracker  受保护进程树 + 安装路径/哈希监视      │
│   ├─ MihomoClient    external-controller REST（只读为主）  │
│   ├─ EgressProbe     经专用监听器的出口探测                │
│   ├─ Quarantine      隔离序列执行器                        │
│   └─ AuditLog        本地 JSONL，不含秘密                  │
└───────────────────────────────────────────────────────────┘
               │
   Windows Firewall / WFP      Mihomo（用户已有，不由本项目管理）
```

- **Guard Service** 以 LocalSystem 运行，修改防火墙需要管理员权限。它是策略的唯一写入方。
- **Launcher UI** 不需要提权，只通过命名管道发命令、收状态。
- **Mihomo** 由用户现有客户端管理。本项目只**读**它的运行状态，只做一项**写**操作：隔离时把保护组切到 `REJECT`、关闭受保护连接。不重写订阅，不改其他组。
- 服务被停掉或崩溃时：防火墙静态规则仍在，保证静态 fail-closed；运行时监控失效。UI 必须明确显示"监控离线"。

### 3.2 为什么受保护进程用显式代理，不用 TUN

- 显式代理让应用把**主机名**交给代理（HTTP CONNECT），本机不需要为这些目标做 DNS 解析，也就不容易出现 DNS 泄露。
- 受保护进程的防火墙规则是"只许连回环"，TUN 走的是虚拟网卡地址，会被这条规则一起挡住。这正是想要的效果：受保护进程只有一条路。
- 用户的其他程序可以继续用 TUN 或系统代理，与本项目无关。但 TUN 关闭或切换不能影响受保护路径（列入故障矩阵 FT-05）。

### 3.3 技术选型（建议，实现方可调整，但须说明理由）

- 语言：.NET 8（C#）。服务、命名管道、WMI/CIM、P/Invoke WFP 都有成熟支持。Go 也可以接受。
- 防火墙：第一版用 Windows Defender Firewall 规则（`MSFT_NetFirewallRule`，CIM / `New-NetFirewallRule`）。需要按用户 SID 过滤时（第 5 阶段）评估改用 WFP 原生过滤器（`FWPM_CONDITION_ALE_USER_ID`）。
- 配置与日志：本地 JSON / JSONL，路径在 `%ProgramData%\AiEgressGuard\`（服务）和 `%LOCALAPPDATA%\AiEgressGuard\`（UI），都不在仓库里。
- 控制器连接：**必须同时支持命名管道和 HTTP**。勘察发现 Clash Verge Rev 默认关闭 HTTP 控制器（`external-controller: ''`），只开放命名管道 `external-controller-pipe`。MihomoClient 优先用命名管道（并核验管道服务端进程确实是 Mihomo），HTTP 只在用户显式开启且绑定回环时使用。不要为了方便去打开 HTTP 控制器。
- Clash Verge Rev 的生效层：勘察发现启用了 Verge 的 DNS 覆盖（`enable_dns_settings: true`），实际生效的 DNS 配置来自 Verge 的 DNS 覆盖文件，而不是订阅。修改 DNS 时要写到这个覆盖层或 Verge 的扩展脚本/合并配置中，并在订阅刷新后复查（FT-07）。

---

## 4. 保护对象与执行边界

### 4.1 进程清单（必须在运行时发现，不能写死）

| 对象 | 发现方式 | 进程边界 | 备注 |
| --- | --- | --- | --- |
| Claude Desktop 主程序及 Electron 子进程 | `Get-AppxPackage`（勘察确认为 MSIX 包，安装在 `C:\Program Files\WindowsApps\Claude_<版本>_x64__<发布者ID>\app\Claude.exe`）；Squirrel 安装作为备选发现路径保留 | 程序路径规则；P0 评估改用按包身份（Package Family Name / 包 SID）的规则 | **目录名带版本号，每次更新都会变**，路径规则会静默失效。按包身份写规则可以跨版本生效，但 MSIX 的完全信任桌面应用不运行在 AppContainer 中，包 SID 条件是否对它生效必须实测；不生效则退回路径规则 + RT-07 在新版本首次启动前补规则 |
| Desktop 内置的 Code 引擎 / 辅助进程 | 第 0 阶段实测枚举进程树确定 | 待定 | 不能假定与主程序同一路径 |
| Claude Code CLI | 查 PATH / 安装位置 | 程序路径规则（第一版） | 靠 `HTTPS_PROXY` 环境变量走代理。**已确认使用官方原生安装版**（有独立可执行文件）。npm 全局安装时实际联网的是共享的 `node.exe`，按路径封它会锁死用户所有 Node 工具，这是第 0 节禁止的；所以 Preflight 遇到 npm 版要报"无法保护"（PF-19）。原生版会自动更新，可执行文件的实际路径和版本目录是否随更新变化，由 P0 确认，变化按 RT-07 处理 |
| MCP server、bash、git、python 等子工具 | 进程树 | **程序路径规则覆盖不到** | 第 5 阶段用独立用户账户 + 按 SID 过滤，或虚拟机 |
| Cowork 虚拟机 / 容器 / 远程环境 | — | 不在本项目范围 | 报告中列为"未覆盖" |

**原则**：绝不通过全局封锁共享的 shell、Python、git 来"模拟所有子进程都已隔离"。做不到覆盖的就在报告里写"未覆盖"。

### 4.2 每个对象的代理注入方式（第 0 阶段必须逐项实测，不能假定生效）

- Claude Desktop（Electron/Chromium）候选方案：启动参数 `--proxy-server=http://127.0.0.1:<LISTENER_PORT>`，`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`。是否支持、是否被应用自身设置覆盖，以当前版本实测为准。
- Claude Code：环境变量 `HTTPS_PROXY` / `HTTP_PROXY` 指向专用监听器，`NO_PROXY` 只放回环。按当前官方 network-config 文档核对。
- 可选的隐私开关（只对 Code 生效，不是 Desktop 的全局开关）：`DISABLE_TELEMETRY=1`、`DISABLE_ERROR_REPORTING=1`、`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`。注意有些开关只要变量非空就生效，关闭时要删除变量，不能设为 `false`。是否启用由用户在配置里决定，默认不启用，UI 说明会影响哪些功能。

注入方式不生效时：防火墙规则仍会让应用连不上网（失败而不是泄露）。Preflight 必须把这种情况识别为"注入失败"并报出来，不能显示为"网络故障"。

---

## 5. 系统层策略（PolicyManager）

### 5.1 规则集

所有规则统一放在一个规则组 `AiEgressGuard` 下，便于枚举和整体移除。规则名不能包含用户路径或其他敏感信息，用编号命名。

**武装态（Armed，常驻）**，对每个受保护程序路径：

| 规则 | 方向 | 动作 | 远端地址 | 协议 | 配置文件 |
| --- | --- | --- | --- | --- | --- |
| AEG-B4-<n> | 出站 | Block | `0.0.0.0-126.255.255.255`, `128.0.0.0-255.255.255.255` | Any | All |
| AEG-B6-<n> | 出站 | Block | `::`, `::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff` | Any | All |

说明：
- Windows 防火墙里 Block 优先于 Allow，所以不能用"全部阻止 + 放行回环"的写法。正确做法是**阻止除回环以外的所有远端地址**。
- 实现时要核对 IPv4 映射地址（`::ffff:0:0/96`）是否会绕过 IPv4 规则：上面的 IPv6 范围已经包含它，但要实测。
- 协议设为 Any，覆盖 TCP、UDP（含 QUIC、STUN）、ICMP。
- 回环放行之后，要允许的只有专用监听器端口。是否进一步限制到具体回环端口，第 0 阶段评估（同一程序可能还需要别的本地 IPC 端口）。

**隔离态（Quarantined）**，在武装态基础上追加：

| 规则 | 方向 | 动作 | 远端地址 |
| --- | --- | --- | --- |
| AEG-Q-<n> | 出站 | Block | Any（包括回环） |

隔离态连回环代理也封死，让应用连"把新请求交给代理"都做不到。

### 5.2 防火墙生效前提（Preflight 必查）

- `MpsSvc` 服务正在运行。
- 三个配置文件（Domain/Private/Public）在 **ActiveStore** 中均为 Enabled。
- `AllowLocalFirewallRules` 没有被组策略禁用。如果被禁用，本地规则写了也不生效，必须直接失败并说明原因。
- 规则在 `-PolicyStore ActiveStore` 中**实际存在且已启用**，程序路径与当前安装路径一致，没有被其他条件（接口类型、用户、本地地址）缩窄。
- 没有针对受保护程序的 "Override block rules"（经过身份验证的绕过）规则。
- 有第三方防火墙或安全软件接管时，标记为"无法验证"，不能标为通过。

### 5.3 生命周期

- 安装服务时：发现路径 → 写入武装态规则 → 立即回读 ActiveStore 核验。
- 卸载时：只删除 `AiEgressGuard` 规则组和本项目写入的 NRPT 规则（见 5.4）；删除前提示用户此后受保护应用会恢复直连。
- 不修改任何不属于本项目的防火墙规则和 NRPT 规则；不修改网卡的 DNS 服务器设置。

### 5.4 系统 DNS 接管（D8 已确认要处理）

**要解决的问题**：防火墙按程序拦截，但 DNS 查询是 Windows 的 DNS Client 服务（Dnscache，svchost）代替程序发出的，不受受保护程序的规则约束。受保护应用走显式代理时一般不在本机解析目标域名，但 WebRTC、`NO_PROXY` 判断、辅助进程、本机其他程序（浏览器、更新器）仍可能让 AI 相关域名经系统解析器发给**校园网 DNS**。

**方案：只对 AI 相关域名做 NRPT 定向，不接管整机 DNS。**

- 用 NRPT（Name Resolution Policy Table）为受保护命名空间（如 `.anthropic.com`、`.claude.ai`、`.claude.com`，完整清单见下）添加规则，名称服务器指向 Mihomo 在回环上的 DNS 监听（`dns.listen`）。NRPT 只接受 53 端口，所以 Mihomo DNS 需要监听回环 53 端口；该端口是否被占用（如 Internet 连接共享）、NRPT 是否接受回环地址，P0 实测确认。
- Mihomo 侧用 `nameserver-policy` 让这些域名走**加密 DNS 并经保护组发出**（DoH 地址末尾指定 `#<GROUP>`）。DoH 服务器用 IP 字面量写，避免再依赖校园网 DNS 去解析 DoH 服务器的域名；具体服务器由用户在本地配置中批准，仓库不提供。启动前和运行时都要确认 `#<GROUP>` 引用的组真实存在（不存在的名字可能被 Mihomo 当成网卡名，见 PF-07）。
- **为什么不接管整机 DNS**：校园网登录认证页、内网资源都依赖校园 DNS，整机改到回环会让认证掉线后无法重新登录。Windows 严格路由下整机回环 DNS 也有已知问题（skill 明确要求先测试）。
- 受保护命名空间清单放在本地配置，默认值来自官方网络配置文档；P0 期间用控制器连接记录（专用监听器上实际访问过的域名）补全。清单变更要记审计日志。
- 写入 NRPT 后执行 `Clear-DnsClientCache`，避免继续使用之前从校园 DNS 拿到的缓存结果。
- 规则名统一带前缀（如 `AEG-NRPT-<n>`）或注释标识，便于枚举和卸载；不改动已有的企业/学校 NRPT 规则。若已有规则覆盖同一命名空间（更具体的规则优先），Preflight 报冲突并拒绝启动。
- **失败时必须拒绝**：Mihomo DNS 监听不可用时，受保护域名的解析应直接失败，不能回落到网卡 DNS。NRPT 在名称服务器不可达时是否会回落，P0 / FT-13 必须实测；如果会回落，第一版改为在运行时把这种情况判为违规并隔离，并在报告中写为"存在缺口"。
- **检测**：启用 DNS Client 操作日志（`Microsoft-Windows-DNS-Client/Operational`，或订阅同名 ETW 提供程序），监测受保护命名空间的查询是否被发往非回环 DNS 服务器（RT-13）。具体事件 ID 和字段由 P0 确认。启用日志属于整机设置变更，安装时记录原始状态，卸载时恢复。

**节点自身的解析（`proxy-server-nameserver`）**：节点地址是域名时，要先解析才能连上。校园网 DNS 可能劫持或污染、也会看到你在解析哪个节点域名。要求：节点用 IP 字面量，或 `proxy-server-nameserver` 使用用户批准的 IP 字面量加密 DNS；**禁止**使用 `dhcp://` 或 `system`（它们会跟着校园网 DNS 走）。校园网屏蔽公共加密 DNS 时，结果是节点连不上（失败），不能改回校园 DNS 兜底。

---

## 6. 本地配置（仓库外）

路径：`%ProgramData%\AiEgressGuard\guard.config.json`，ACL 只允许 Administrators 和 SYSTEM 写入。仓库里只放 `guard.config.schema.json` 和一个全部是占位符的示例。

```jsonc
{
  "schemaVersion": 1,
  "mihomo": {
    "controllerUrl": "http://127.0.0.1:<CONTROLLER_PORT>",   // 必须是回环地址，否则拒绝
    "secretSource": "dpapi",                                  // dpapi | read-from-mihomo-config
    "protectedListener": { "name": "<LISTENER_NAME>", "port": "<LISTENER_PORT>" },
    "protectedGroup": "<GROUP_NAME>",
    "pinnedEgress": "PINNED_EGRESS",
    "allowRejectMember": true
  },
  "egress": {
    "expected": "<EXPECTED_EGRESS_IP_OR_CIDR>",
    "probeEndpoints": ["https://ping0.cc/ip"],               // D5 已确认；只取纯文本 IP，见 8.1
    "probeIntervalSec": 300
  },
  "dns": {
    "expectedProxyServerNameserverViaGroup": "<GROUP_OR_NODE>",
    "forbidSystemResolverFallback": true,
    "mihomoDnsListen": "127.0.0.1:53",                       // NRPT 目标，P0 确认可用
    "protectedNamespaces": [".anthropic.com", ".claude.ai", ".claude.com"],  // 默认值，P0 按官方文档和实测补全
    "nrptRulePrefix": "AEG-NRPT",
    "forbiddenNameserverSchemes": ["dhcp://", "system"]
  },
  "network": {
    "recheckDebounceSec": 3,                                  // 网络变化后去抖再复查，见 9.1
    "degradedMaxSec": 1800                                    // 降级状态最长保持时间，超时提示用户
  },
  "protectedApps": [
    { "id": "claude-desktop", "discovery": "auto", "inject": "electron-flags" },
    { "id": "claude-code",    "discovery": "auto", "inject": "env" }
  ],
  "codePrivacyEnv": { "DISABLE_TELEMETRY": false, "DISABLE_ERROR_REPORTING": false, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": false },
  "monitor": { "pollIntervalSec": 5, "configHashIntervalSec": 30 },
  "quarantine": { "gracefulStopTimeoutSec": 10 }
}
```

- 控制器 secret 不以明文写入配置：用 DPAPI（LocalMachine 范围）加密保存，或每次从 Mihomo 运行配置读取。
- `expected` 出口只保存在本地。审计日志里只记录"匹配 / 不匹配"以及加盐哈希，不记录明文 IP。

---

## 7. 状态机

```
            install
 [Unarmed] ─────────► [Armed] ◄──────────────────────────────┐
                        │  Preflight 请求                    │
                        ▼                                    │
                  [Preflighting] ── 任一 PF 失败 ──► [Blocked] ┤ 用户修复后重试
                        │ 全部通过                           │
                        ▼                                    │
                     [Ready] ── Launch ──► [Launching]       │
                                              │ 进程出现 +   │
                                              │ 首次 RT 通过 │
                                              ▼              │
                                          [Running] ── 用户停止 ──┘
                                           │    ▲
                         网络离线/无法验证  │    │ 网络恢复 + 完整复查通过
                        （配置不变量都通过）▼    │
                                          [Degraded]
                                              │
                              任一 RT 违规 / 服务异常 / 复查不通过
                              （Running 和 Degraded 都适用）
                                              ▼
                                       [Quarantining] ─► [Quarantined]
                                                               │ 用户显式 Reset
                                                               │ + 重新 Preflight 全部通过
                                                               ▼
                                                            [Armed]
```

规则：
- `Armed` 是底线状态：静态规则始终在。任何状态都不会回到"没有规则"，只有卸载才会。
- `Quarantined` **不能自动恢复**，必须用户显式 Reset，并且重新跑完 Preflight。防止策略来回抖动。
- `Launching` 阶段如果在超时内没有观察到受保护进程连到专用监听器，判定为注入失败，转 `Quarantined`。
- 服务启动时如果发现受保护进程已经在运行（用户绕过启动器启动的），直接进入 `Running` 并立刻跑一次完整 RT。RT 不通过就隔离。
- `Degraded`（降级）只用于"**网络本身不通**"的情况，例如校园网认证过期、断网、ping0.cc 不可达，同时 RT-01～05、RT-11、RT-14 这些配置不变量全部通过。此时保护组里只有固定节点和 REJECT，防火墙仍在，应用只会连不上、不会走别的路，所以不需要隔离、也不需要用户手动重置。网络恢复后必须先完整复查（含出口探测）全部通过才回到 `Running`；复查发现出口变了或配置变了，直接隔离。降级超过 `degradedMaxSec` 时提示用户。
- 区分"不通"和"违规"是为了适配校园网（9.1）：认证定期过期、DHCP 定期续租会频繁造成短暂断网，如果都当违规隔离，用户会被迫反复手动重置。

---

## 8. 启动前门禁（Preflight，PF-xx）

所有检查都是只读的。任一项为"失败"或"无法验证"都拒绝启动。结果以 `{id, status, evidenceSummary}` 返回，`evidenceSummary` 不含秘密。

| ID | 检查内容 | 通过条件 | 对应 skill 条目 |
| --- | --- | --- | --- |
| PF-01 | 控制器可达且身份可信 | 命名管道：管道能应答 `/version` 并返回 Mihomo 版本字段（比按进程名匹配更可靠）；HTTP：回环地址且 secret 鉴权成功 | 不接受身份不明的控制器 |
| PF-02 | 专用监听器存在 | 运行配置中存在该 listener，绑定在回环、端口一致，`proxy` 指向保护组 | 专用监听器固定入站 |
| PF-03 | 保护组成员 | 成员恰好是 `{PINNED_EGRESS}` 或 `{PINNED_EGRESS, REJECT}`；不含 DIRECT、其他节点、url-test/fallback/load-balance 子组 | 不添加兜底 |
| PF-04 | 保护组当前选择 | `now == PINNED_EGRESS` | — |
| PF-05 | 空组行为 | 支持 `empty-fallback` 的版本中，其有效值为拒绝；不支持则模拟节点缺失（见 FT-02）后确认拒绝 | 空组默认策略 |
| PF-06 | 规则顺序 | 以受保护流量为目标时，不存在排在保护规则之前、可命中的 DIRECT 规则（专用监听器直连到组时，此项改为确认 listener 不走规则） | 规则顺序 |
| PF-07 | DNS 配置 | `nameserver`、`default-nameserver`、`proxy-server-nameserver`、`direct-nameserver`、`nameserver-policy`、`fallback` 每一项的出口都可解释；引用的代理名真实存在（不存在的名字可能被当成网卡名） | DNS 路径 |
| PF-08 | `respect-rules` 依赖 | 启用时，节点域名的解析有不依赖代理自身的已验证引导路径 | 循环依赖 |
| PF-09 | 防火墙前提 | 5.2 节全部满足 | 有效防火墙 |
| PF-10 | 规则覆盖当前路径 | 每个受保护可执行文件的当前路径和哈希都有对应规则 | 升级后路径变化 |
| PF-11 | 出口探测 | **经专用监听器**访问用户批准的端点，观测到的出口与 `expected` 一致；同时由控制器 `/connections` 确认这次探测连接的链路是 `PINNED_EGRESS` | 正控制 + 关联 |
| PF-12 | 直连被拒（负控制） | 以受保护程序身份（或同路径的测试副本，见 10.2）直接连外部地址，结果是**防火墙拒绝**（区分 EACCES 与超时、ENETUNREACH） | 负结果要区分原因 |
| PF-13 | IPv6 | 受保护程序的 IPv6 直连被拒；"系统当前没有 IPv6"必须如实记录为"未测"，不能记为通过 | IPv6 |
| PF-14 | UDP/WebRTC | 节点的 UDP 能力明确：要么经允许出口实测通过，要么明确被拒；不允许出现跳过规则的情况 | UDP |
| PF-15 | 新鲜 DNS 查询 | 通过专用路径解析一个随机子域名，确认结果来自预期解析链路；同一时间窗内系统解析器没有出现该名字的外发查询（第 2 阶段起要求，第一版可标"未测"） | 随机标记查询 |
| PF-16 | NRPT 生效 | `Get-DnsClientNrptPolicy`（有效策略，不只是已写入的规则）中每个受保护命名空间都指向 Mihomo 回环 DNS；没有冲突的更具体规则 | DNS 路径 |
| PF-17 | 受保护域名经系统解析器的实际路径 | 用系统解析器（如 `Resolve-DnsName`）查询受保护命名空间下的随机子域名：请求到达 Mihomo DNS，Mihomo 经保护组发出加密查询（控制器连接记录可见），DNS Client 日志里没有发往网卡 DNS 的记录；NXDOMAIN 要确认是真实的 NXDOMAIN 响应而不是超时 | 随机标记查询、负结果区分原因 |
| PF-18 | Mihomo DNS 不依赖校园网 DNS | `default-nameserver`、`proxy-server-nameserver`、受保护域名的 `nameserver-policy` 都不含 `dhcp://`、`system`；**不含明文 UDP 53 的上游**（勘察确认校园网会透明劫持出站 UDP 53，写成公网 IP 也会被校园 DNS 应答）；DoH/DoT 主机名的引导解析只依赖 IP 字面量的加密上游 | 循环依赖、DNS 路径 |
| PF-20 | 引导用加密 DNS 可达 | `proxy-server-nameserver` 和 `default-nameserver` 中的加密上游，从当前网络**直连**可达（TCP 连接 + 一次真实查询成功）；不可达则拒绝启动并提示"校园网可能屏蔽该加密 DNS"，不自动换成明文或系统 DNS | 失败即拒绝 |
| PF-21 | Mihomo DNS 监听只绑定回环 | `dns.listen` 为 `127.0.0.1:53`（必要时另加 `[::1]:53`），而不是 `:53` / `0.0.0.0:53`；后者会让校园网内其他机器能使用本机 DNS | 最小暴露 |
| PF-19 | Claude Code 为原生安装 | PATH 中第一个 `claude` 解析到原生可执行文件；PATH 中没有排在前面的 npm 包装脚本（`claude.cmd` / `claude.ps1`）；规则覆盖该可执行文件的当前路径 | 程序路径规则覆盖 |

PF-11 的探测本身也会产生流量：只请求最小数据，端点由用户批准；外部检测站给出的地区、国旗或"完美"评分都不能当证据。

### 8.1 出口探测端点：ping0.cc（D5 已确认）

> **已过时（v2）**：ping0.cc 现对程序请求返回验证码，端点已改为 `api.ipify.org` / `ipinfo.io/ip`；PF-11 的阻止条件也已改为"节点不通"或"出口运营商/国家不在允许范围"，探测站不可用不再阻止启动。见文首"v2 变更摘要"。下文保留原始推理。

- 程序化探测只用 `https://ping0.cc/ip`：返回纯文本的出口 IP，便于解析和比对。不要抓取首页 HTML，页面结构随时会变。
- `https://ping0.cc/geo` 会额外返回地区和 ASN，只在 UI 中给用户参考显示。地区、ASN、"IP 类型"或风险评分都是第三方标签，不作为 PF-11 / RT-06 的判定依据；判定只比对 IP 是否等于本地配置的 `expected`。
- 请求必须经过**专用监听器**发出（与受保护应用同一路径），并用控制器 `/connections` 确认这次探测的链路以 `PINNED_EGRESS` 结尾。经其他代理入口或直连得到的结果不能证明受保护路径。
- 隐私代价：ping0.cc 每次都会看到出口 IP 和请求时间。所以探测间隔保持默认 300 s，不要缩短到秒级；User-Agent 用固定的通用值，不带用户名或机器信息。
- 端点失效判断：超时、非 200、返回内容不是合法 IP，都记为"无法验证"。启动前检查时直接拒绝启动；运行中如果其他配置不变量都通过，进入 `Degraded`（见第 7 节），网络恢复后完整复查；**返回了合法 IP 但与 `expected` 不一致**才是违规，立即隔离（与 D7 一致）。**不准**因为 ping0.cc 不可用就自动换到别的检测站，备用端点只能由用户在本地配置中显式添加。
- 限流：遇到 429 或明显的限流响应时，记录为"无法验证"，并按指数退避延长下次探测间隔，但不能视为通过。

---

## 9. 运行时监控（RuntimeMonitor，RT-xx）

监控的对象是**不变量被破坏的那一刻**，不是每个数据包。

| ID | 不变量 | 采集方式 | 频率 | 违规动作 |
| --- | --- | --- | --- | --- |
| RT-01 | 保护组成员与当前选择不变 | `GET /proxies/<group>` | 5 s | 隔离 |
| RT-02 | 专用监听器仍存在、绑定不变 | `GET /configs` 加 listener 信息；运行配置文件哈希 | 30 s | 隔离 |
| RT-03 | 受保护连接的链路全部以 `PINNED_EGRESS` 结尾 | `GET /connections`（或其 WebSocket 推送），按入站名 / 源端口 / 进程路径筛选 | 5 s 或推送 | 隔离 |
| RT-04 | 受保护进程没有到非回环地址的连接 | `GetExtendedTcpTable` / `GetExtendedUdpTable`，按 PID 树过滤 | 5 s | 隔离（说明防火墙规则失效，严重级别最高） |
| RT-05 | 防火墙规则仍在 ActiveStore 中且已启用 | CIM 查询 + 规则变更事件（安全日志 4946–4948 或 Firewall 运行日志） | 事件 + 30 s 兜底 | 重新武装 + 隔离 |
| RT-06 | 出口未漂移 | EgressProbe | `probeIntervalSec` | 隔离 |
| RT-07 | 受保护程序路径、哈希不变；没有出现未覆盖的新可执行文件 | 目录监视 + 进程创建事件 | 事件 | 若是受保护进程树里出现新路径：先补规则，补好之前隔离 |
| RT-08 | 受保护进程树中没有未登记的外联子进程 | 进程树枚举 + 连接表 | 5 s | 第一版只告警并记"未覆盖"；第 5 阶段后改为隔离 |
| RT-09 | Mihomo 与控制器存活 | 健康检查 | 5 s | 隔离（此时应用本来也连不上，隔离是为了把状态说清楚） |
| RT-10 | 服务自身心跳 | UI 侧检查 | 5 s | UI 显示"监控离线，仅静态保护" |
| RT-11 | 本项目的 NRPT 规则仍在有效策略中且未被改动 | `Get-DnsClientNrptPolicy` + 规则内容哈希 | 30 s + 网络变化时 | 重新写入并清 DNS 缓存；写不回去则隔离 |
| RT-12 | 网络环境变化 | 网卡地址/路由变化通知（`NotifyIpInterfaceChange`、`NotifyUnicastIpAddressChange`）、DHCP 客户端事件、网卡 DNS 服务器列表（含 IPv6 RDNSS）差异 | 事件 | **变化本身不算违规**；去抖 `recheckDebounceSec` 后立即复查 RT-01～06、RT-11、RT-13、RT-14，复查不通过才隔离 |
| RT-13 | 受保护命名空间的查询没有发往非回环 DNS | DNS Client 操作日志 / ETW | 实时 | 隔离（严重：说明 NRPT 失效或被绕过） |
| RT-14 | Mihomo DNS 配置没有引入 `dhcp://`、`system`、明文 UDP 上游或校园 DNS 依赖 | 运行配置 | 30 s | 隔离 |

关联方法（RT-03 / RT-04）：系统 TCP 表给出 `PID → 本地端口`；控制器连接里的 `metadata.sourcePort` 对应这个本地端口；同时用 `chains` 字段看链路。要考虑 PID 复用：用"PID + 进程创建时间"作为身份标识。

降噪：第一版对一次性的 RT-01/02/03/06 违规不做"连续 N 次才触发"，宁可误隔离。误报率在第 4 阶段根据实测数据再调整，调整理由写进文档。

### 9.1 校园网 DNS 轮换与认证掉线的处理

校园网的特点：DHCP 定期续租时可能下发不同的 DNS 服务器（IPv4 和 IPv6 RDNSS 各自变化）；网卡切换（宿舍有线 ↔ 无线、不同楼宇 AP）时 DNS 和网关都会变；认证会定期过期，过期期间外网不通、DNS 可能被劫持到认证页；部分校园网会透明劫持 53 端口的 UDP 查询。

设计上的应对：

1. **受保护路径根本不依赖校园 DNS。** 受保护应用走显式代理，域名交给代理；受保护命名空间由 NRPT 送到 Mihomo 回环 DNS；Mihomo 用 IP 字面量的加密 DNS 并经保护组发出；节点用 IP 字面量或独立的加密引导解析（PF-18）。所以校园 DNS 怎么轮换，都不应改变受保护流量的解析路径。**勘察已确认本校园网透明劫持出站 UDP 53**（TCP 53 和 IPv6 53 未劫持），所以任何明文 UDP 上游——哪怕写的是公网 DNS 的 IP——实际都是校园 DNS 在应答，必须全部排除（PF-18）。
2. **轮换是触发复查的信号，不是违规。** RT-12 收到网络变化事件后去抖几秒，再复查 NRPT 是否仍生效、Mihomo DNS 配置是否仍不依赖系统 DNS、出口是否仍一致。只有复查失败才隔离。这样 DHCP 续租不会造成误隔离。
3. **认证掉线进入降级，不进入隔离。** 掉线期间节点连不上、ping0.cc 也不可达，按第 7 节进入 `Degraded`；重新认证后完整复查通过就自动恢复。复查时出口 IP 与预期不一致（例如认证页把请求劫持了、或节点被换了）则隔离。ping0.cc 返回的如果是认证页的 HTML 而不是合法 IP，按"无法验证"处理，不能误判为出口一致。
4. **认证页本身不受影响。** NRPT 只覆盖受保护命名空间，浏览器打开校园认证页仍走校园 DNS，用户随时可以重新登录。
5. **网卡切换后复查防火墙规则的配置文件范围。** 新网络可能被识别成不同的网络配置文件（公用/专用/域），规则设置为 All 配置文件，RT-12 复查时确认这一点。
6. **校园网可能屏蔽公共加密 DNS 或代理协议。** 这会表现为节点或加密 DNS 不可达，结果是失败（降级），不能自动改用校园 DNS 或直连。UI 要能把"校园网拦截"与"节点故障"区分提示：在降级状态下，提示用户检查认证状态以及加密 DNS / 节点是否被屏蔽。
7. **校园网有可用的公网 IPv6，但不下发 IPv6 DNS。** 勘察确认：IPv6 地址通过 SLAAC 获得、IPv6 连通性为 Internet，没有 RDNSS。这意味着受保护程序存在真实可用的 IPv6 直连路径（不是理论上的），AEG-B6 规则和 PF-13 / FT-11 是必需项，不能标"未测"。
8. **DHCP 租期 24 小时。** 续租时 DNS 是否变化由 P0 的网络变化记录器（16.3）观察确定；在拿到结果前，按"会变化"设计。

---

## 10. 隔离序列（Quarantine）

触发后严格按顺序执行，每一步都记录耗时和结果：

1. **封堵**：写入 AEG-Q 规则（受保护程序全部出站，包括回环）。
2. **核验封堵**：从 ActiveStore 回读确认已生效。失败时重试一次；仍失败则把整个保护组切到 REJECT，并在 UI 上显示最高级别告警。
3. **切断代理侧路径**：`PUT /proxies/<group>`，选择 `REJECT`（前提是组里有这个成员）。
4. **关闭现有连接**：对 RT-03 识别出的受保护连接逐个调用 `DELETE /connections/<id>`。只关受保护连接，不能用全量 `DELETE /connections`，以免影响用户其他程序。
5. **停应用**：先发送正常关闭（WM_CLOSE / 正常退出），超时后再强制结束进程树。
6. **核验**：受保护 PID 树已不存在；连接表里没有残留连接。
7. **审计**：写入触发项、时间线、变更前后配置哈希和每一步结果。

**顺序为什么不能调换**：如果先停代理或先改配置，应用待发的重试请求会走系统默认路径直连出去。先封堵，保证后面每一步发生时都不存在可走的路。

**限制要写进 UI 和报告**：隔离只能阻止后续请求。已经交给代理、正在传输的数据，以及已经发出的 DNS 查询和 TLS 握手，都无法撤回。

---

## 11. 故障矩阵与测试方法

### 11.1 必须实测的故障（FT-xx）

| ID | 故障 | 预期 | 常见误判（不能当作通过） |
| --- | --- | --- | --- |
| FT-01 | 固定节点拒绝连接或不可达 | 受保护请求失败；不切换节点，不直连 | 只看组里没有备用成员 |
| FT-02 | 节点从订阅中消失（订阅刷新） | 空组或生成策略明确拒绝；RT-01 触发隔离 | 被自动选上另一个节点 |
| FT-03 | 专用监听器不可用（端口关闭） | 应用失败；直接外连仍被防火墙拒绝 | 把临时分区当成全局退出测试 |
| FT-04 | DNS 上游不可用 | 查询失败；不转向未批准的解析器 | 把缓存命中当作安全 |
| FT-05 | TUN 关闭 / 系统代理关闭 / 网络切换（Wi-Fi ↔ 有线） | 受保护路径不受影响，或明确失败 | 用节点故障的结果代替 |
| FT-06 | Mihomo 进程退出 | 应用失败；没有任何外连 | 只测了一个独立实例就写"整个代理退出也安全" |
| FT-07 | 订阅更新覆盖了扩展层配置 | RT-02/RT-01 检测到并隔离 | 只检查了更新前的状态 |
| FT-08 | Claude Desktop 升级，路径变化 | 新路径首次联网前已有规则，或已被隔离 | 只检查旧版本 |
| FT-09 | Guard Service 被停止 | 静态规则仍生效；UI 显示监控离线 | — |
| FT-10 | 防火墙规则被删除或禁用 | RT-05 检测到 → 重新武装 → 隔离 | — |
| FT-11 | IPv6 直连 | 被拒 | ENETUNREACH 只说明当时不可达，不等于被拒 |
| FT-12 | WebRTC/STUN | 没有公网候选，或只有允许出口 | 把私网候选 / mDNS 名称当成泄露或当成安全 |
| FT-13 | Mihomo DNS 监听不可用 | 受保护域名经系统解析器的查询失败，**不回落到网卡 DNS**（DNS Client 日志和物理网卡抓包都无该名字的外发查询） | 把超时当成"已阻止"，没有确认是否发生回落 |
| FT-14 | DHCP 续租 / 网卡 DNS 服务器变更（`ipconfig /renew`，或测试网络里改 DHCP 下发的 DNS） | NRPT 仍生效；受保护域名仍走回环；RT-12 复查通过，不误隔离 | 只看续租前的状态 |
| FT-15 | 校园网认证过期 / 断网后恢复 | 掉线期间进入降级、无外连；恢复后完整复查通过才回到运行；认证页劫持的响应不被当成出口一致 | 把认证页 HTML 当成探测成功 |
| FT-16 | 网卡 DNS 被劫持或记录所有查询（测试网络中把网卡 DNS 指向一台会记录日志的测试解析器） | 测试解析器日志里没有任何受保护命名空间的查询 | 只在一个时间点检查 |
| FT-17 | 有线 ↔ 无线切换、网络配置文件变化 | 防火墙规则在新配置文件下仍生效，NRPT 仍生效 | 只测了一种网卡 |
| FT-18 | Claude Desktop（MSIX）自动更新 | 新版本目录在首次联网前已被规则覆盖（按包身份规则，或 RT-07 抢先补路径规则）；补不上则新版本启动被隔离 | 只测当前版本 |

### 11.2 测试环境要求

- **10.2 隔离实例**：故障测试用独立的 Mihomo 实例（独立配置目录、独立端口），加上一个"受保护程序替身"——与受保护程序同路径规则的小测试程序，或复制到受保护目录下的探针程序。不在用户的活动 Claude 会话上测。
- 测真正的全局故障（FT-05、FT-06）之前，必须先确认有独立的恢复路径，并取得用户授权。
- 抓包：在**物理网卡**上做有时间边界的抓包（pktmon 或 Wireshark/Npcap），记录接口映射、过滤条件和丢包统计。零抓包结果必须有**正控制**：同一时间窗内确实抓到了允许出口的双向流量。
- 所有测试原始证据（抓包、日志、配置）只保存在仓库外。仓库里只放测试程序和步骤。

### 11.3 报告格式

每个 PF / RT / FT 项都标为以下四类之一：**实测通过 / 配置已验证 / 未测 / 存在缺口**，并写明测试时间、版本、样本、观察时间窗、正控制、故障层级和恢复结果。

---

## 12. 审计日志

- 位置：`%ProgramData%\AiEgressGuard\audit\YYYY-MM-DD.jsonl`，ACL 与配置文件相同。
- 每条记录：`ts`、`event`（preflight / launch / rt_violation / quarantine_step / reset / policy_change）、`ids`、`status`、`durationMs`、`configHash`、`appVersion`、`mihomoVersion`。
- **不记录**：IP 明文、节点名、secret、订阅地址、用户名路径。需要比对的值记录加盐哈希，盐只存在本地。
- 隔离事件额外记录"暴露时间窗"：从最后一次 RT 全部通过的时间，到封堵生效的时间。这是用户事后判断影响范围的唯一依据。

---

## 13. 分阶段工作包（交给实现 agent）

每个工作包相对独立，可以分配给不同的 agent；依赖关系在"前置"列标明。

| 阶段 | 工作包 | 前置 | 产出 | 验收 |
| --- | --- | --- | --- | --- |
| P0 | **实地勘察（spike）** | — | 勘察报告（仓库外）+ 仓库内的结论摘要（不含参数） | 回答下面 13.1 的全部问题 |
| P1 | **只读审计 CLI** | P0 | `aeg audit` 命令：执行 PF-01 至 PF-11，输出四类结论 | 在用户机器上运行，结论与手工核对一致 |
| P2 | **PolicyManager + 服务骨架** | P1 | 服务安装/卸载、规则武装、ActiveStore 核验、PF-09/10/12/13 | FT-03、FT-09、FT-10、FT-11 通过 |
| P3 | **启动器 + 运行时监控** | P2 | UI、命名管道、状态机、RT-01 至 RT-07、RT-09、RT-10 | FT-01、FT-02、FT-07、FT-08 通过 |
| P4 | **隔离序列** | P3 | Quarantine 七步、Reset 流程、暴露时间窗审计 | 每个触发源都能走完七步；FT-04、FT-06 通过 |
| P4b | **系统 DNS 接管与校园网适配** | P4 | 5.4 的 NRPT 管理（写入/核验/卸载）、Mihomo DNS 检查、DNS Client 日志监测、网络变化复查、`Degraded` 状态；PF-15～18、PF-20、PF-21、RT-11～14 | FT-13～FT-17 通过；在用户真实校园网上连续运行至少 24 小时（覆盖一次 DHCP 续租和一次认证过期），无误隔离、无受保护域名发往校园 DNS |
| P5 | **Code/MCP 执行边界** | P4b | 独立本地账户运行 Claude Code，WFP 按 SID 过滤；RT-08 升级为隔离 | MCP / git / python 子进程直连被拒；用户其他工具不受影响 |
| P6 | **加固与发布检查** | P5 | 升级监视、误报调优、发布前秘密扫描流程 | FT-05、FT-12 通过；按 privacy-and-sharing 的发布检查完成 |

### 13.1 P0 必须回答的问题

1. 当前 Claude Desktop 的安装方式、可执行文件集合、进程树（包括 Code 引擎、网络辅助进程），以及升级后路径如何变化。
2. `--proxy-server` 和 WebRTC 相关参数在当前版本是否生效；应用自身的代理设置是否会覆盖启动参数。
3. Claude Code 原生安装版的可执行文件位置、自动更新机制（更新后路径是否变化、更新流量是否遵守代理）；对 `HTTPS_PROXY` 的支持范围；它启动的 MCP 子进程是否继承环境变量、是否遵守代理。
4. Mihomo 版本；控制器 API 是否提供 listeners 信息、`/connections` 是否包含 `sourcePort`、`process`/`processPath`、`chains`；是否支持 `empty-fallback`。
5. 用户客户端（例如 Clash Verge Rev）的扩展层优先级，以及订阅刷新是否会覆盖专用监听器和保护组。
6. 防火墙"阻止非回环"规则在受保护程序上的实测效果：回环代理可用，IPv4、IPv6、UDP 直连全部被拒，返回码是什么。
7. Windows 防火墙按用户 SID 过滤的出站规则在没有 IPsec 的情况下是否可用；不可用时，WFP 原生过滤器是否可行。
8. 是否存在组策略或第三方安全软件接管防火墙。
   （勘察：未登记第三方防火墙；但装有 360 安全卫士/360 杀毒，可能挂接网络过滤。需要实测 Windows 防火墙规则在 360 运行时确实生效，以及 360 是否会拦截或改写本项目写入的规则和 NRPT。）
9. NRPT 能否把命名空间指向 `127.0.0.1`；回环 53 端口是否被占用；Mihomo DNS 监听不可用时 NRPT 是否回落到网卡 DNS。
10. DNS Client 操作日志 / ETW 中能用来判断"查询发往哪个服务器"的事件 ID 和字段。
11. 用户校园网的实际行为：DHCP 租期和续租时 DNS 是否变化、是否下发 IPv6 RDNSS、是否透明劫持 53 端口、是否屏蔽公共 DoH/DoT、认证过期周期，以及过期时 HTTP/HTTPS 请求被如何劫持。
12. 受保护命名空间的完整清单（官方网络配置文档 + 专用监听器上实际访问到的域名）。

### 13.2 仓库结构建议

```
ai-egress-guard-launcher/
  DESIGN.md                    本文件
  docs/                        结论摘要、测试步骤（不含参数）
  schema/guard.config.schema.json
  examples/guard.config.example.jsonc   全部占位符
  src/GuardService/
  src/Launcher/
  src/Cli/                     aeg audit
  tests/unit/
  tests/probes/                受保护程序替身、探测工具
  .gitignore                   排除 *.local.json、audit/、captures/、*.pcapng、*.etl
```

---

## 14. 需要用户确认的决策（实现前锁定）

| 编号 | 问题 | 默认值 |
| --- | --- | --- |
| D1 | 保护对象：只有 Desktop，还是 Desktop + Code CLI | **已确认**：Desktop + Claude Code 命令行工具（官方原生安装版）都保护；MCP 子工具在 P5 之前标为"未覆盖" |
| D2 | 保护组是否允许 `REJECT` 作为第二个成员（用于隔离切换） | **已确认**：允许 |
| D3 | 普通浏览器访问 claude.ai 是否纳入保护 | **已确认**：不纳入（浏览器的 AI 域名解析由 D8 的 NRPT 覆盖，但浏览器其他流量不受保护）；报告中写明 |
| D4 | 国内流量直连是否保留（只影响非受保护程序） | **已确认**：保留 |
| D5 | 出口探测端点 | **已确认**：`https://ping0.cc/ip`，规则见 8.1 |
| D6 | 是否默认启用 Code 的隐私环境变量 | **已确认**：不默认启用，在 UI 中可选 |
| D7 | 违规是否需要连续多次才触发隔离 | **已确认**：单次违规即隔离；网络不通（无法验证）不算违规，进入 `Degraded` |
| D8 | 系统 DNS 客户端（Dnscache）层面的泄露如何处理 | **已确认：要处理**。只对受保护命名空间做 NRPT 定向到 Mihomo 回环 DNS，不接管整机 DNS，并适配校园网 DNS 轮换，见 5.4、9.1，P4b 实现 |

---

## 15. 已知残余风险（必须出现在最终交付报告里）

- 已发出的数据、DNS 查询、TLS SNI 无法撤回；隔离只影响之后的请求。
- 应用可以知道本机有代理，服务端也可能识别出口类型；本项目不处理这些。
- 程序路径规则覆盖不到 P5 之前的 MCP、shell 等子工具，以及 Cowork 虚拟机、容器和远程环境。
- 系统 DNS 客户端的解析只对受保护命名空间做了定向；清单之外的域名（例如未收录的新子服务、第三方 CDN、统计域名）仍走校园 DNS。清单需要随官方文档维护。
- NRPT 在名称服务器不可达时是否回落，取决于 P0 / FT-13 实测；若会回落，只能靠 RT-13 事后发现并隔离，第一次查询已经泄露。
- 管理员可以绕过一切；本项目防的是失误和配置漂移，不防有意为之。
- 自带 DoH 的流量藏在 HTTPS 里，抓包看不到明文 DNS 不等于没有解析；需要结合有效配置判断。

---

## 16. 第一轮本机只读勘察结论（2026-11-01）

> 只读采集，未改动任何设置。原始数据（含 IP、路径）保存在仓库外 `%LOCALAPPDATA%\AiEgressGuard\p0\`，本节只写结论和对设计的影响。

### 16.1 现状

| 项目 | 观察结果 | 对设计的影响 |
| --- | --- | --- |
| 网络 | 单一 WLAN（校园网 802.1X），网络配置文件为"公用"；DHCP 租期 24 小时；两台校园内网 DNS | 9.1 按 24 小时续租周期设计 |
| IPv6 | 有公网 IPv6（SLAAC，多个临时地址），IPv6 连通性为 Internet；**不下发 IPv6 DNS** | IPv6 直连路径真实存在，AEG-B6 与 PF-13 必须实现并实测 |
| **UDP 53 劫持** | 向一个不可路由的测试地址（TEST-NET）发 UDP DNS 查询，收到了应答，内容与校园 DNS 一致；TCP 53 和 IPv6 53 没有应答 | **校园网透明劫持出站 UDP 53**。任何明文 UDP 上游实际都是校园 DNS 在应答 → PF-18 收紧 |
| 校园 DNS 的 NXDOMAIN | 查询不存在的域名，返回空应答而不是报错 | 判定 NXDOMAIN 要看响应码，不能只看"没有记录"（verification.md 的要求） |
| 加密 DNS 可达性（直连，仅 TCP 连接） | 部分国外公共加密 DNS 的 443 / 853 端口超时，部分可连；国内公共 DoH/DoT 可连 | 引导解析要选当前网络实测可达的加密上游，PF-20 每次启动都要验证；不能写死 |
| Mihomo | Clash Verge Rev + `verge-mihomo`，服务模式运行；TUN 关闭；系统代理关闭；混合端口启用；**没有专用 listener**；没有进程规则；保护组尚未建立 | PF-02 / PF-03 当前必然失败，需要先按第 3 节建立专用 listener 和保护组 |
| Mihomo 控制器 | HTTP 控制器关闭，只开放命名管道 | MihomoClient 必须支持命名管道（3.3） |
| Mihomo DNS | DNS 覆盖由 Verge 管理；监听 `:53`（所有地址）；fake-ip 模式；`default-nameserver` 含 `system` 和明文 UDP 上游；`nameserver` 首项是明文 UDP 公网 DNS（实际会被校园网劫持） | 违反 PF-18、PF-21。需要把监听改为回环，去掉 `system` 和明文 UDP 上游；这些改动在 P1 审计确认后、由用户批准再做 |
| 回环 53 端口 | 已被 Mihomo 占用；Internet 连接共享服务未运行 | NRPT 指向 Mihomo 回环 DNS 在端口层面可行；NRPT 能否接受回环地址仍需实测 |
| 系统 DoH 设置 | 系统内置有 DoH 服务器条目 | P0 确认系统 DoH 是否对网卡 DNS 生效，以及与 NRPT 的优先级 |
| DNS Client 操作日志 | 未启用 | RT-13 需要启用；属于整机设置，安装时记录原状态，卸载时恢复 |
| NRPT | 当前没有任何规则 | 无冲突 |
| 防火墙 | MpsSvc 运行；三个配置文件均启用，默认出站"允许"；允许本地规则；未登记第三方防火墙；尚无本项目规则 | PF-09 的前提满足 |
| 安全软件 | 360 安全卫士、360 杀毒、Windows Defender | 360 可能挂接网络过滤或拦截规则改动，P0 第 8 项必须实测 |
| Claude Desktop | **MSIX 包**，版本目录带版本号；主进程 + 6 个子进程，路径相同 | 4.1 改为按包发现；路径随更新变化 → FT-18 |
| **Claude Desktop 当前连接** | 采集时有一条已建立的连接，**直接连到外部 IPv6 地址的 443 端口**，没有连到本机代理 | **目前没有任何保护：Desktop 正在用校园网 IPv6 直连。**这与系统代理关闭、TUN 关闭的状态一致 |
| Claude Code | 仍是 npm 全局安装，未找到原生安装版 | PF-19 当前必然失败；需要用户先安装原生版并卸载 npm 版 |
| ping0.cc | `/ip` 返回纯文本 IP，格式符合 8.1 的预期 | 可以作为探测端点 |

### 16.2 用户实施前需要完成的准备（不需要写代码）

1. 安装 Claude Code 官方原生版，卸载 npm 版，确认 `claude` 解析到原生可执行文件。
2. 决定在开始实现前，是否先让 Claude Desktop 走代理，以止住当前的 IPv6 直连（例如临时打开 Verge 系统代理）。注意：系统代理不能阻止 IPv6 直连的回落，只是让多数请求先走代理；真正的保证要等 P2 的防火墙规则。

### 16.3 正在进行的观察

- 后台运行只读网络变化记录器 `%LOCALAPPDATA%\AiEgressGuard\p0\netlog.ps1`（每 60 秒检查一次，默认运行 72 小时），只在状态变化时写入 `netlog.jsonl`：网卡、SSID、网络配置文件、IPv4 / 网关 / DHCP 服务器、租约时间、IPv4 / IPv6 DNS、IPv6 前缀、Windows 网络连通性探测结果（用于识别认证掉线）。
- 它不改任何设置，也不访问第三方检测站。停止方法：`Stop-Process -Id (Get-Content "$env:LOCALAPPDATA\AiEgressGuard\p0\netlog.pid")`。电脑重启后不会自动继续。
- 用途：回答 13.1 第 11 项中的"续租时 DNS 是否变化"和"认证过期周期"。

### 16.4 仍未回答的 P0 问题

13.1 的第 2（Electron 代理参数）、3（原生 Claude Code 更新与 MCP 代理行为）、4（控制器连接字段、`empty-fallback`）、6（阻止规则实测）、7（按 SID 过滤）、9（NRPT 指向回环、是否回落）、10（DNS Client 日志事件字段）、12（受保护域名完整清单）项，都需要改动配置或在隔离实例中测试，留给 P0 的实现 agent 在用户授权后完成。
