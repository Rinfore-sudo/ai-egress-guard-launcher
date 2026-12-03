(function () {
  'use strict';

  /* 只在浏览器预览里启用；WebView2 里由后端提供视图（与向导页的判断方式一致）。 */
  var webview = window.chrome && window.chrome.webview ? window.chrome.webview : null;
  if (webview || window.AegMock) {
    return;
  }

  var GENERATION = 1;
  var BUSY_DELAY = 1500;
  var MONITOR_ON_TEXT = '持续检查已开';
  var MONITOR_OFF_TEXT = '持续检查未开';
  var BASE_LOG = ['22:18:59 正在检查…', '22:19:20 检查完成：没有发现问题'];
  var DEMO_CONFIRM_ID = 'c-0123456789ab';
  var DEMO_CONFIRM_TEXT = '这条线路最近 3 次测速都超过 300 毫秒。\n继续使用可能偶尔断线或打不开页面。\n\n确定现在切换到这条线路吗？';
  var monitorOn = false;
  var busyTimer = 0;
  var demoConfirmTimer = 0;
  var demoConfirmShown = false;
  var demoReplies = [];
  var tzState = null;
  var tzChoice = null;
  var switchTimer = 0;
  var prepareSwitchTimer = 0;
  var recoveryTimer = 0;
  var desktopUpdateTimer = 0;
  var kycTimer = 0;
  var lineTestTimer = 0;
  var loginTimer = 0;
  var accountsState = null;
  var desktopUpdateState = null;
  var kycState = null;
  var nextAccountId = 4;
  var push = null;

  var ACCOUNT_COLORS = ['#f97316', '#16794a', '#8a6100', '#2563eb', '#b42323', '#7a6656'];
  var SWITCH_SEQUENCE = [
    { step: 'gated', message: '正在隔离网络并关闭现有连接…' },
    { step: 'node', message: '正在切换固定线路并探测出口…' },
    { step: 'timezone', message: '正在按出口调整电脑时区…' },
    { step: 'rules', message: '正在更新 Desktop / Code 规则…' },
    { step: 'launch', message: '正在启动目标账号专用浏览器…' },
    { step: 'verify', message: '正在核验浏览器会话…' }
  ];
  var SWITCH_SEQUENCE_DESKTOP = [
    { step: 'gated', message: '正在隔离网络并关闭现有连接…' },
    { step: 'node', message: '正在切换固定线路并探测出口…' },
    { step: 'timezone', message: '正在按出口调整电脑时区…' },
    { step: 'rules', message: '正在更新 Desktop / Code 规则…' },
    { step: 'desktop-quiesce', message: '正在关闭 Claude Desktop…' },
    { step: 'desktop-swap', message: '正在切换 Claude Desktop 工作区…' },
    { step: 'launch', message: '正在启动目标账号专用浏览器…' },
    { step: 'verify', message: '正在核验浏览器会话…' },
    { step: 'desktop-launch', message: '正在启动 Claude Desktop…' },
    { step: 'desktop-verify', message: '正在核验 Claude Desktop 工作区…' }
  ];
  var ROLLBACK_SEQUENCE = [
    { step: 'rollback-browser', message: '正在关闭目标账号浏览器…' },
    { step: 'rollback-rules', message: '正在恢复 Desktop / Code 规则…' },
    { step: 'rollback-timezone', message: '正在恢复原电脑时区…' },
    { step: 'rollback-node', message: '正在切回原账号固定线路…' }
  ];

  function clone(value) {
    return JSON.parse(JSON.stringify(value));
  }

  var TOOLS = {
    options: [
      { id: 'direct', name: '直连' },
      { id: 'node:taiwan-a3', name: '台湾线路 A3' },
      { id: 'node:us-1', name: '美国 1' }
    ],
    selected: 'direct',
    note: '开发工具走这条线路；Claude 不能用它',
    programs: [
      {
        path: 'C:\\Users\\me\\AppData\\Local\\Programs\\cursor\\Cursor.exe',
        name: 'Cursor',
        exists: true,
        traffic: 'recent'
      },
      {
        path: 'C:\\Program Files\\JetBrains\\PyCharm 2024.1\\bin\\pycharm64.exe',
        name: 'PyCharm',
        exists: false
      }
    ],
    restrict: false,
    restrictAvailable: true,
    max: 20,
    restrictNeedsBuiltin: false,
    port: 7903,
    picker: null
  };

  // W46: what the backend's '添加程序' list looks like (index + display only; the page never sends paths).
  var PICKER_ITEMS = [
    { index: 0, name: 'VS Code', path: 'C:\\Users\\me\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe', group: 'known', added: false },
    { index: 1, name: 'Cursor', path: 'C:\\Users\\me\\AppData\\Local\\Programs\\cursor\\Cursor.exe', group: 'known', added: true },
    { index: 2, name: 'PowerShell 7', path: 'C:\\Program Files\\PowerShell\\7\\pwsh.exe', group: 'known', added: false },
    { index: 3, name: 'DBeaver', path: 'C:\\Users\\me\\AppData\\Local\\DBeaver\\dbeaver.exe', group: 'start', added: false },
    { index: 4, name: 'Windows PowerShell', path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', group: 'start', added: false }
  ];

  var SAMPLE_PROGRAMS = [
    { path: 'C:\\Users\\me\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe', name: 'Visual Studio Code' },
    { path: 'C:\\Program Files\\Git\\bin\\bash.exe', name: 'Git Bash' },
    { path: 'C:\\Program Files\\nodejs\\node.exe', name: 'Node.js' },
    { path: 'C:\\Users\\me\\AppData\\Local\\Programs\\DBeaver\\dbeaver.exe', name: 'DBeaver' }
  ];
  var TOOLS_EMPTY = clone(TOOLS);
  TOOLS_EMPTY.programs = [];
  TOOLS_EMPTY.restrict = false;
  TOOLS_EMPTY.restrictAvailable = false;
  var nextProgram = 1;

  function mockTools() {
    return hashName() === 'tools-empty' ? TOOLS_EMPTY : TOOLS;
  }

  function refreshTools(tools) {
    tools.restrictAvailable = tools.programs.length > 0;
    if (!tools.restrictAvailable) {
      tools.restrict = false;
    }
  }

  function addRandomProgram(tools) {
    if (tools.programs.length >= tools.max) {
      return;
    }
    var available = SAMPLE_PROGRAMS.filter(function (sample) {
      return !tools.programs.some(function (program) {
        return program.path.toLowerCase() === sample.path.toLowerCase();
      });
    });
    var pick;
    if (available.length > 0) {
      pick = available[Math.floor(Math.random() * available.length)];
    } else {
      var n = nextProgram++;
      pick = {
        path: 'C:\\Users\\me\\AppData\\Local\\Programs\\demo-' + n + '\\Demo' + n + '.exe',
        name: 'Demo ' + n
      };
    }
    tools.programs.push({ path: pick.path, name: pick.name, exists: true });
    refreshTools(tools);
  }

  function monitorView() {
    return {
      enabled: monitorOn,
      text: monitorOn ? MONITOR_ON_TEXT : MONITOR_OFF_TEXT
    };
  }

  function defaultTimeZoneForHash(name) {
    if (name === 'auto-tz-disabled') {
      return { state: 'switched', current: '东京', target: '东京', clockChanges: true,
        restartDesktop: false, mode: 'auto', autoDisabledNotice: true, autoTimeZoneOriginal: true, autoDisableBlocked: false };
    }
    if (name === 'tz-ask') {
      return {
        state: 'ask',
        current: '北京',
        target: '东京',
        clockChanges: true,
        restartDesktop: false,
        mode: 'auto'
      };
    }
    if (name === 'tz-restart') {
      return {
        state: 'switched',
        current: '台北',
        target: '台北',
        clockChanges: false,
        restartDesktop: true,
        mode: 'auto'
      };
    }
    return {
      state: 'switched',
      current: '台北',
      target: '台北',
      clockChanges: false,
      restartDesktop: false,
      mode: 'auto'
    };
  }

  function currentTimeZone() {
    if (!tzState) {
      tzState = defaultTimeZoneForHash(hashName());
    }
    return clone(tzState);
  }

  function resetTimeZone() {
    tzChoice = null;
    tzState = defaultTimeZoneForHash(hashName());
  }

  function clearSwitchTimer() {
    if (switchTimer) {
      window.clearTimeout(switchTimer);
      switchTimer = 0;
    }
  }

  function clearPrepareSwitchTimer() {
    if (prepareSwitchTimer) {
      window.clearTimeout(prepareSwitchTimer);
      prepareSwitchTimer = 0;
    }
  }

  function clearRecoveryTimer() {
    if (recoveryTimer) {
      window.clearTimeout(recoveryTimer);
      recoveryTimer = 0;
    }
  }

  function clearDesktopUpdateTimer() {
    if (desktopUpdateTimer) {
      window.clearTimeout(desktopUpdateTimer);
      desktopUpdateTimer = 0;
    }
  }

  function clearKycTimer() {
    if (kycTimer) {
      window.clearTimeout(kycTimer);
      kycTimer = 0;
    }
  }

  function clearLineTestTimer() {
    if (lineTestTimer) {
      window.clearTimeout(lineTestTimer);
      lineTestTimer = 0;
    }
  }

  function clearLoginTimer() {
    if (loginTimer) {
      window.clearTimeout(loginTimer);
      loginTimer = 0;
    }
  }

  function formatClockHHmm() {
    var now = new Date();
    function two(v) {
      return (v < 10 ? '0' : '') + v;
    }
    return two(now.getHours()) + ':' + two(now.getMinutes());
  }

  function formatKycTime() {
    var now = new Date();
    function two(v) {
      return (v < 10 ? '0' : '') + v;
    }
    return now.getFullYear() + '-' + two(now.getMonth() + 1) + '-' + two(now.getDate())
      + ' ' + two(now.getHours()) + ':' + two(now.getMinutes());
  }

  function defaultDesktopUpdateForHash(name) {
    if (name === 'desktop-update') {
      return {
        state: 'needed',
        message: 'Claude Desktop 已更新到新版本，需要授权一次才能继续受保护',
        detail: ''
      };
    }
    if (name === 'desktop-update-working') {
      return {
        state: 'working',
        message: 'Claude Desktop 已更新到新版本，需要授权一次才能继续受保护',
        detail: ''
      };
    }
    if (name === 'desktop-update-failed') {
      return {
        state: 'failed',
        message: 'Claude Desktop 已更新到新版本，需要授权一次才能继续受保护',
        detail: '管理员授权已取消或写入防火墙规则失败'
      };
    }
    return null;
  }

  function currentDesktopUpdate() {
    if (!desktopUpdateState && hashName() !== 'legacy') {
      desktopUpdateState = defaultDesktopUpdateForHash(hashName());
    }
    return desktopUpdateState ? clone(desktopUpdateState) : null;
  }

  function resetDesktopUpdate() {
    clearDesktopUpdateTimer();
    desktopUpdateState = defaultDesktopUpdateForHash(hashName());
  }

  function defaultKycForHash(name) {
    if (name === 'legacy') {
      return null;
    }
    if (name === 'login-needed') {
      return {
        loggedIn: false,
        available: false,
        reason: '请先登录 Claude',
        running: false,
        result: null
      };
    }
    if (name === 'login-done') {
      return {
        loggedIn: true,
        available: true,
        reason: null,
        running: false,
        result: null
      };
    }
    if (name === 'blocked' || name === 'isolated') {
      return {
        loggedIn: true,
        available: false,
        reason: '保护尚未就绪，暂不能检查',
        running: false,
        result: null
      };
    }
    if (name === 'accounts-switching' || name === 'accounts-rollback' || name === 'accounts-rollback-demo'
        || name === 'accounts-recovering' || name === 'accounts-recovery-failed' || name === 'accounts-recovery-admin'
        || name === 'accounts-conflict' || name === 'desktop-swap-switching'
        || name === 'switch-browser-verify') {
      return {
        loggedIn: true,
        available: false,
        reason: '正在切换或恢复账号，暂不能检查',
        running: false,
        result: null
      };
    }
    if (name === 'kyc-cooldown') {
      return {
        loggedIn: true,
        available: false,
        reason: '冷却中，请 45 秒后再试',
        running: false,
        result: null
      };
    }
    if (name === 'kyc-unrecognized') {
      return {
        loggedIn: true,
        available: true,
        reason: null,
        running: false,
        result: {
          status: 'unrecognized',
          label: '未识别的状态',
          detail: 'manual_review_v2',
          checkedAt: '2026-11-13 15:20',
          accountChanged: false
        }
      };
    }
    if (name === 'kyc-running') {
      return {
        loggedIn: true,
        available: true,
        reason: null,
        running: true,
        result: null
      };
    }
    if (name === 'kyc-ok') {
      return {
        loggedIn: true,
        available: true,
        reason: null,
        running: false,
        result: {
          status: 'ok',
          label: '无需 KYC',
          detail: 'not_required',
          checkedAt: '2026-11-13 15:20',
          accountChanged: false
        }
      };
    }
    if (name === 'kyc-required') {
      return {
        loggedIn: true,
        available: true,
        reason: null,
        running: false,
        result: {
          status: 'required',
          label: '需要 KYC',
          detail: 'required',
          checkedAt: '2026-11-13 15:20',
          accountChanged: false
        }
      };
    }
    if (name === 'kyc-unknown') {
      return {
        loggedIn: null,
        available: true,
        reason: null,
        running: false,
        result: {
          status: 'unknown',
          label: '无法读取',
          detail: '未登录',
          checkedAt: '2026-11-13 15:20',
          accountChanged: false
        }
      };
    }
    if (name === 'kyc-changed') {
      return {
        loggedIn: true,
        available: true,
        reason: null,
        running: false,
        result: {
          status: 'ok',
          label: '无需 KYC',
          detail: 'approved',
          checkedAt: '2026-11-13 15:20',
          accountChanged: true
        }
      };
    }
    return {
      loggedIn: true,
      available: true,
      reason: null,
      running: false,
      result: null
    };
  }

  function currentKyc() {
    if (!kycState && hashName() !== 'legacy') {
      kycState = defaultKycForHash(hashName());
    }
    return kycState ? clone(kycState) : null;
  }

  function resetKyc() {
    clearKycTimer();
    kycState = defaultKycForHash(hashName());
  }

  function defaultAccountLines() {
    return [
      { name: '日本东京 01|高速', region: '日本', regionCode: 'JP', usedBy: [], test: null },
      { name: '日本东京 02|KDDI', region: '日本', regionCode: 'JP', usedBy: [], test: null },
      { name: '日本东京 03|IIJ', region: '日本', regionCode: 'JP', usedBy: [], test: null },
      { name: '日本大阪 01|软银', region: '日本', regionCode: 'JP', usedBy: [], test: null },
      { name: '新加坡 01|狮城', region: '新加坡', regionCode: 'SG', usedBy: [], test: null },
      { name: '新加坡 02|Singtel', region: '新加坡', regionCode: 'SG', usedBy: [], test: null },
      { name: '台湾线路 A2|示例', region: '台湾', regionCode: 'TW', usedBy: [], test: null },
      { name: '台湾线路 A3|示例', region: '台湾', regionCode: 'TW', usedBy: [], test: null },
      { name: '台湾线路 B1|示例', region: '台湾', regionCode: 'TW', usedBy: [], test: null },
      { name: '台湾高雄 02|BGP', region: '台湾', regionCode: 'TW', usedBy: [], test: null },
      { name: '美国圣何塞 02|CN2', region: '美国', regionCode: 'US', usedBy: [], test: null },
      { name: '美国洛杉矶 01|直连', region: '美国', regionCode: 'US', usedBy: [], test: null },
      { name: '美国西雅图 03|Cogent', region: '美国', regionCode: 'US', usedBy: [], test: null },
      { name: '中转节点 02', region: null, regionCode: null, usedBy: [], test: null },
      { name: '实验节点 Alpha', region: null, regionCode: null, usedBy: [], test: null }
    ];
  }

  function defaultAccountItems() {
    return [
      {
        id: 'acc-1',
        name: '账号 1',
        color: '#f97316',
        isOwner: true,
        line: '台湾线路 A3|示例',
        lines: ['台湾线路 A3|示例', '台湾线路 B1|示例'],
        backups: ['台湾线路 B1|示例'],
        exitRegion: '台湾',
        exitSummary: '台湾 · 示例运营商',
        lineValid: true,
        loggedIn: true,
        sharedWith: []
      },
      {
        id: 'acc-2',
        name: '账号 2',
        color: '#16794a',
        isOwner: false,
        line: '日本东京 01|高速',
        lines: ['日本东京 01|高速'],
        backups: [],
        exitRegion: '日本',
        exitSummary: '日本 · KDDI',
        lineValid: true,
        loggedIn: false,
        sharedWith: ['账号 3']
      },
      {
        id: 'acc-3',
        name: '账号 3',
        color: '#8a6100',
        isOwner: false,
        line: '日本东京 01|高速',
        lines: ['日本东京 01|高速'],
        backups: [],
        exitRegion: '日本',
        exitSummary: '日本 · KDDI',
        lineValid: false,
        loggedIn: true,
        sharedWith: ['账号 2']
      }
    ];
  }

  function fullAccountItems() {
    var items = defaultAccountItems();
    items[2].lineValid = true;
    items.push(
      {
        id: 'acc-4',
        name: '账号 4',
        color: '#2563eb',
        isOwner: false,
        line: '台湾线路 A2|示例',
        lines: ['台湾线路 A2|示例'],
        backups: [],
        exitRegion: '台湾',
        exitSummary: '台湾 · 示例运营商',
        lineValid: true,
        loggedIn: true,
        sharedWith: []
      },
      {
        id: 'acc-5',
        name: '账号 5',
        color: '#b42323',
        isOwner: false,
        line: '美国洛杉矶 01|直连',
        lines: ['美国洛杉矶 01|直连'],
        backups: [],
        exitRegion: '美国',
        exitSummary: '美国 · Cogent',
        lineValid: true,
        loggedIn: false,
        sharedWith: []
      }
    );
    return items;
  }

  function getAccountLineList(item) {
    if (!item || typeof item !== 'object') {
      return [];
    }
    var raw = Array.isArray(item.lines) && item.lines.length > 0
      ? item.lines
      : [item.line].concat(Array.isArray(item.backups) ? item.backups : []);
    var seen = {};
    var out = [];
    raw.forEach(function (name) {
      var trimmed = typeof name === 'string' ? name.trim() : '';
      if (trimmed && !seen[trimmed] && out.length < 5) {
        seen[trimmed] = true;
        out.push(trimmed);
      }
    });
    return out;
  }

  function recomputeLines(acc) {
    if (!acc || !Array.isArray(acc.lines)) {
      return;
    }
    var items = Array.isArray(acc.items) ? acc.items : [];
    acc.lines.forEach(function (line) {
      line.usedBy = items.filter(function (item) {
        return getAccountLineList(item).indexOf(line.name) >= 0;
      }).map(function (item) {
        return item.name;
      });
    });
  }

  function defaultAccountsForHash(name) {
    if (name === 'legacy') {
      return null;
    }
    if (name === 'accounts-verge') {
      return {
        available: false,
        reason: '多账号需要使用自带内核模式',
        enabled: false,
        active: null,
        previous: null,
        switching: null,
        recovering: false,
        lines: defaultAccountLines(),
        items: []
      };
    }
    if (name === 'accounts-off') {
      return {
        available: true,
        reason: null,
        enabled: false,
        active: null,
        previous: null,
        switching: null,
        recovering: false,
        lines: defaultAccountLines(),
        items: []
      };
    }
    var switching = null;
    if (name === 'accounts-switching') {
      switching = {
        to: 'acc-2',
        step: 'node',
        message: '正在切换固定线路并探测出口…'
      };
    } else if (name === 'accounts-rollback') {
      switching = {
        to: 'acc-2',
        step: 'rollback',
        message: '核验未通过，正在回到原来的账号…'
      };
    } else if (name === 'accounts-rollback-demo') {
      switching = {
        to: 'acc-2',
        step: ROLLBACK_SEQUENCE[0].step,
        message: ROLLBACK_SEQUENCE[0].message
      };
    } else if (name === 'accounts-conflict') {
      switching = {
        to: 'acc-2',
        step: 'node',
        message: '正在切换固定线路并探测出口…'
      };
    } else if (name === 'desktop-swap-switching') {
      switching = {
        to: 'acc-2',
        step: 'desktop-swap',
        message: '正在切换 Claude Desktop 工作区…'
      };
    } else if (name === 'switch-browser-verify') {
      switching = {
        to: 'acc-2',
        step: 'verify',
        message: '正在核验浏览器会话…',
        timeZone: 'switch',
        hint: '正在核验专用浏览器，约 30 秒，请先不要关闭它'
      };
    }
    var lastError = null;
    if (name === 'accounts-recovery-failed') {
      lastError = { step: 'verify', code: 'browser-missing', at: '15:20',
        message: '未找到专用浏览器程序，请修复，修复后点重试恢复' };
    }
    if (name === 'accounts-recovery-admin') {
      lastError = { step: 'verify', at: '15:20',
        message: '需要管理员确认才能补回防火墙和 DNS 规则，点「重试恢复」再试（PF-10、PF-16、PF-17）' };
    }
    if (name === 'accounts-error') {
      lastError = {
        step: 'browser',
        message: '浏览器没有按时启动',
        at: '15:20'
      };
    }
    var mismatch = name === 'accounts-mismatch' || name === 'accounts-conflict';
    var items = name === 'accounts-full' ? fullAccountItems() : defaultAccountItems();
    if (name === 'login-needed' && items.length > 0) {
      items[0].loggedIn = false;
    } else if (name === 'login-done' && items.length > 0) {
      items[0].loggedIn = true;
    }
    if (name === 'switch-tz-ask' || name === 'switch-browser-verify') {
      if (items.length >= 1) {
        items[0].timeZone = {
          target: 'Taipei Standard Time',
          display: '(UTC+08:00) 台北',
          sameOffset: true
        };
      }
      if (items.length >= 2) {
        items[1].timeZone = {
          target: 'Tokyo Standard Time',
          display: '(UTC+09:00) 大阪，札幌，东京',
          sameOffset: false
        };
      }
      if (items.length >= 3) {
        items[2].timeZone = {
          target: 'Tokyo Standard Time',
          display: '(UTC+09:00) 大阪，札幌，东京',
          sameOffset: false
        };
      }
    } else if (name === 'switch-tz-unknown') {
      if (items.length >= 1) {
        items[0].timeZone = {
          target: 'Taipei Standard Time',
          display: '(UTC+08:00) 台北',
          sameOffset: true
        };
      }
      if (items.length >= 2) {
        items[1].timeZone = null;
      }
      if (items.length >= 3) {
        items[2].timeZone = null;
        items[2].lineValid = true;
      }
    }
    var desktopSwap = null;
    if (name === 'desktop-swap-off') {
      desktopSwap = {
        enabled: false,
        available: true,
        reason: null,
        experimentsPassed: false,
        placeholder: false
      };
      if (items.length >= 3) {
        items[0].desktop = 'own';
        items[1].desktop = 'owner-only';
        items[2].desktop = 'owner-only';
      }
    } else if (name === 'desktop-swap-on' || name === 'desktop-swap-switching') {
      desktopSwap = {
        enabled: true,
        available: true,
        reason: null,
        experimentsPassed: true,
        placeholder: false
      };
      if (items.length >= 3) {
        items[0].desktop = 'own';
        items[1].desktop = 'new';
        items[2].desktop = 'own';
      }
    }
    if (name === 'identity-changed') {
      if (items.length >= 1) {
        items[0].loggedIn = true;
        items[0].identity = { state: 'bound', duplicateWith: null };
      }
      if (items.length >= 2) {
        items[1].loggedIn = true;
        items[1].identity = { state: 'changed', duplicateWith: null };
      }
      if (items.length >= 3) {
        items[2].loggedIn = true;
        items[2].identity = { state: 'bound', duplicateWith: null };
      }
    } else if (name === 'identity-duplicate') {
      if (items.length >= 1) {
        items[0].loggedIn = true;
        items[0].identity = { state: 'duplicate', duplicateWith: items[2] ? items[2].name : '账号 3' };
      }
      if (items.length >= 2) {
        items[1].identity = { state: 'none', duplicateWith: null };
      }
      if (items.length >= 3) {
        items[2].loggedIn = true;
        items[2].identity = { state: 'duplicate', duplicateWith: items[0] ? items[0].name : '账号 1' };
      }
    } else if (name === 'identity-bound') {
      items.forEach(function (accItem) {
        accItem.loggedIn = true;
        accItem.identity = { state: 'bound', duplicateWith: null };
      });
    }
    var stateObj = {
      available: true,
      reason: null,
      enabled: true,
      active: 'acc-1',
      previous: 'acc-2',
      switching: switching,
      recovering: name === 'accounts-recovering' || name === 'accounts-conflict',
      recoveryFailed: name === 'accounts-recovery-failed' || name === 'accounts-conflict' || name === 'accounts-recovery-admin',
      recoveryNeedsAdmin: name === 'accounts-recovery-admin',
      lastError: lastError,
      consistency: mismatch ? 'mismatch' : 'ok',
      consistencyMessage: mismatch ? '当前账号「账号 1」与实际线路或程序规则不一致' : null,
      lines: defaultAccountLines(),
      items: items
    };
    if (desktopSwap) {
      stateObj.desktopSwap = desktopSwap;
    }
    recomputeLines(stateObj);
    return stateObj;
  }

  function currentAccounts() {
    if (!accountsState && hashName() !== 'legacy') {
      accountsState = defaultAccountsForHash(hashName());
    }
    return accountsState ? clone(accountsState) : null;
  }

  function resetAccounts() {
    clearSwitchTimer();
    clearPrepareSwitchTimer();
    clearRecoveryTimer();
    clearLineTestTimer();
    clearLoginTimer();
    nextAccountId = hashName() === 'accounts-full' ? 6 : 4;
    accountsState = defaultAccountsForHash(hashName());
  }

  function recomputeShared(items) {
    items.forEach(function (item) {
      var mine = getAccountLineList(item);
      item.sharedWith = items.filter(function (other) {
        if (other.id === item.id) {
          return false;
        }
        var otherLines = getAccountLineList(other);
        return mine.some(function (lineName) {
          return otherLines.indexOf(lineName) >= 0;
        });
      }).map(function (other) {
        return other.name;
      });
    });
    if (accountsState) {
      recomputeLines(accountsState);
    }
  }

  function findMockAccount(id) {
    if (!accountsState || !Array.isArray(accountsState.items)) {
      return null;
    }
    var i;
    for (i = 0; i < accountsState.items.length; i += 1) {
      if (accountsState.items[i].id === id) {
        return accountsState.items[i];
      }
    }
    return null;
  }

  function inferExitRegion(line) {
    if (line.indexOf('日本') >= 0 || line.indexOf('东京') >= 0 || line.indexOf('大阪') >= 0) {
      return '日本';
    }
    if (line.indexOf('美国') >= 0) {
      return '美国';
    }
    if (line.indexOf('新加坡') >= 0) {
      return '新加坡';
    }
    if (line.indexOf('台湾') >= 0 || line.indexOf('台北') >= 0 || line.indexOf('高雄') >= 0) {
      return '台湾';
    }
    return '香港';
  }

  function findMockAccountLine(name) {
    if (!accountsState || !Array.isArray(accountsState.lines)) {
      return null;
    }
    var i;
    for (i = 0; i < accountsState.lines.length; i += 1) {
      if (accountsState.lines[i] && accountsState.lines[i].name === name) {
        return accountsState.lines[i];
      }
    }
    return null;
  }

  function mockExitInfoForLine(lineObj) {
    var code = lineObj && lineObj.regionCode ? lineObj.regionCode : '';
    var name = lineObj ? lineObj.name : '';
    if (name.indexOf('IIJ') >= 0) {
      return { country: 'JP', countryName: '日本', asn: 'AS2497', org: 'IIJ' };
    }
    if (name.indexOf('软银') >= 0) {
      return { country: 'JP', countryName: '日本', asn: 'AS17676', org: 'SoftBank' };
    }
    if (code === 'JP' || name.indexOf('日本') >= 0) {
      return { country: 'JP', countryName: '日本', asn: 'AS2516', org: 'KDDI' };
    }
    if (name.indexOf('CN2') >= 0) {
      return { country: 'US', countryName: '美国', asn: 'AS4134', org: 'ChinaNet' };
    }
    if (code === 'US' || name.indexOf('美国') >= 0) {
      return { country: 'US', countryName: '美国', asn: 'AS174', org: 'Cogent' };
    }
    if (code === 'SG' || name.indexOf('新加坡') >= 0) {
      return { country: 'SG', countryName: '新加坡', asn: 'AS9506', org: 'Singtel' };
    }
    if (name.indexOf('高雄') >= 0) {
      return { country: 'TW', countryName: '台湾', asn: 'AS9924', org: 'TFN' };
    }
    if (code === 'TW' || name.indexOf('台湾') >= 0) {
      return { country: 'TW', countryName: '台湾', asn: 'AS64500', org: '示例运营商' };
    }
    return { country: 'HK', countryName: '香港', asn: 'AS4515', org: 'PCCW' };
  }

  function parseMockLinesArg(values) {
    var raw = [];
    if (typeof values.lines === 'string' && values.lines.trim()) {
      var trimmed = values.lines.trim();
      var parsedJson = null;
      if (trimmed.indexOf('["') === 0) {
        try { parsedJson = JSON.parse(trimmed); } catch (e) { parsedJson = null; }
      }
      raw = Array.isArray(parsedJson) ? parsedJson : values.lines.replace(/，/g, ',').split(',');
    } else {
      if (typeof values.line === 'string' && values.line.trim()) {
        raw.push(values.line);
      }
      if (typeof values.backups === 'string' && values.backups.trim()) {
        raw = raw.concat(values.backups.replace(/，/g, ',').split(','));
      }
    }
    var seen = {};
    var out = [];
    raw.forEach(function (part) {
      var name = typeof part === 'string' ? part.trim() : '';
      if (name && !seen[name] && out.length < 5) {
        seen[name] = true;
        out.push(name);
      }
    });
    return out;
  }

  function buildMockExitSummary(lineObjs, fallbackLine) {
    var seen = {};
    var parts = [];
    lineObjs.forEach(function (lineObj) {
      if (!lineObj || !lineObj.test || lineObj.test.ok !== true) {
        return;
      }
      var country = lineObj.test.countryName || lineObj.test.country || lineObj.region || '';
      var org = lineObj.test.org || lineObj.test.asn || '';
      var text = [country, org].filter(Boolean).join(' · ');
      if (text && !seen[text]) {
        seen[text] = true;
        parts.push(text);
      }
    });
    return parts.length > 0 ? parts.join('、') : inferExitRegion(fallbackLine || '');
  }

  function runSingleMockLineTest(targetLine) {
    var failed = targetLine.name === '实验节点 Alpha' || Math.random() < 0.05;
    var reply;
    if (failed) {
      reply = {
        ok: false,
        latencyMs: null,
        country: null,
        countryName: null,
        asn: null,
        org: null,
        error: '连接超时'
      };
    } else {
      var meta = mockExitInfoForLine(targetLine);
      var latency = Math.floor(85 + Math.random() * 185);
      reply = {
        ok: true,
        latencyMs: latency,
        country: meta.country,
        countryName: meta.countryName,
        asn: meta.asn,
        org: meta.org,
        error: null
      };
      targetLine.region = meta.countryName;
      targetLine.regionCode = meta.country;
    }
    targetLine.test = {
      ok: reply.ok,
      latencyMs: reply.latencyMs,
      country: reply.country,
      countryName: reply.countryName,
      asn: reply.asn,
      org: reply.org,
      at: formatClockHHmm(),
      error: reply.error
    };
    return reply;
  }

  function baseView(tools) {
    var acc = currentAccounts();
    var activeAcc = null;
    if (acc && acc.enabled && Array.isArray(acc.items)) {
      acc.items.some(function (item) {
        if (item.id === acc.active) {
          activeAcc = item;
          return true;
        }
        return false;
      });
    }
    var view = {
      state: 'protected',
      title: '已受保护',
      detail: 'Claude 只能经固定线路上网；其他程序照常上网',
      version: '0.12.0',
      exit: {
        line: activeAcc && activeAcc.line ? activeAcc.line : '台湾线路 A3|示例',
        region: activeAcc && activeAcc.exitRegion ? activeAcc.exitRegion : '台湾',
        asn: 'AS64500',
        org: 'Example Network Operator'
      },
      pills: [
        { icon: 'ti-map-pin', text: activeAcc && activeAcc.exitRegion ? activeAcc.exitRegion : '台湾', tone: 'neutral' },
        { icon: 'ti-building-broadcast-tower', text: 'AS64500 示例运营商', tone: 'neutral' },
        { icon: 'ti-world-off', text: '域名保护已开', tone: 'ok' }
      ],
      timeZone: currentTimeZone(),
      entries: [
        { id: 'web', title: '打开 Claude 网页', detail: '专用浏览器 · 固定版本 153.7.0', ready: true, reason: null },
        { id: 'desktop', title: 'Claude Desktop', detail: '已安装 · 启动后走固定线路', ready: true, reason: null },
        { id: 'code', title: 'Claude Code', detail: '已安装 · 终端里自动走固定线路', ready: true, reason: null }
      ],
      issues: [],
      canRepair: false,
      tools: clone(tools || TOOLS),
      monitor: monitorView(),
      busy: null,
      log: BASE_LOG.slice()
    };
    if (acc) {
      view.accounts = acc;
    }
    var kyc = currentKyc();
    if (kyc) {
      view.kyc = kyc;
    }
    var desktopUpdate = currentDesktopUpdate();
    if (desktopUpdate) {
      view.desktopUpdate = desktopUpdate;
    }
    return view;
  }

  function protectedView() {
    return baseView();
  }

  function toolsEmptyView() {
    return baseView(TOOLS_EMPTY);
  }

  function confirmDemoView() {
    var view = baseView();
    view.title = '确认层演示';
    view.detail = '1 秒后会模拟后端发来一条 warning 确认';
    view.log = BASE_LOG.concat(demoReplies);
    return view;
  }

  function stamp() {
    var now = new Date();
    function two(value) {
      return (value < 10 ? '0' : '') + value;
    }
    return two(now.getHours()) + ':' + two(now.getMinutes()) + ':' + two(now.getSeconds());
  }

  function blockedView() {
    var view = baseView();
    view.state = 'blocked';
    view.title = '有 3 项需要处理';
    view.detail = '处理完之后，Claude 才会经固定线路上网';
    view.pills = [
      { icon: 'ti-map-pin', text: '台湾', tone: 'neutral' },
      { icon: 'ti-alert-triangle', text: '域名保护未开', tone: 'warn' }
    ];
    view.issues = [
      { id: 'PF-10', title: '防火墙规则没有写入', detail: '点一键修复会请求一次授权', severity: 'fail' },
      { id: 'PF-14', title: '系统代理不是直连', detail: '其他程序可能被带到 Claude 的线路上', severity: 'fail' },
      { id: 'RT-11', title: 'DNS 没有拦截 Claude 域名', detail: '浏览器仍可能绕过固定线路解析 Claude', severity: 'warn' }
    ];
    view.canRepair = true;
    view.log = ['22:18:59 正在检查…', '22:19:20 检查完成：有 3 项需要处理'];
    return view;
  }

  function checkingView(label) {
    var view = baseView();
    view.state = 'checking';
    view.title = label;
    view.detail = '正在核对防火墙、DNS 和线路设置，请稍等';
    view.busy = label;
    view.log = ['22:18:59 正在检查…', '22:20:02 ' + label];
    return view;
  }

  function isolatedView() {
    var view = baseView();
    view.state = 'isolated';
    view.title = '已隔离';
    view.detail = '发现 Claude 走了别的出口，已临时断开；真实 IP 没有暴露';
    view.issues = [{ id: 'PF-16', title: 'DNS 规则需要恢复', detail: '点一键修复，恢复后重新检查', severity: 'fail' }];
    view.canRepair = true;
    view.pills = [
      { icon: 'ti-map-pin', text: '台湾', tone: 'neutral' },
      { icon: 'ti-shield-x', text: '已断网', tone: 'bad' }
    ];
    view.log = ['22:20:07 发现 Claude 走了别的出口', '22:20:08 已隔离并断开连接'];
    return view;
  }

  function nodesktopView() {
    var view = baseView();
    view.entries = [
      { id: 'web', title: '打开 Claude 网页', detail: '专用浏览器 · 固定版本 153.7.0', ready: true, reason: null },
      {
        id: 'desktop',
        title: 'Claude Desktop',
        detail: '未安装',
        ready: false,
        reason: '这台电脑没有安装 Claude Desktop'
      },
      {
        id: 'code',
        title: 'Claude Code',
        detail: '未安装',
        ready: false,
        reason: '这台电脑没有安装 Claude Code'
      }
    ];
    return view;
  }

  function tzAskView() {
    var view = baseView();
    view.exit = {
      line: '日本东京 01|高速',
      region: '日本',
      asn: 'AS2516',
      org: 'KDDI CORPORATION'
    };
    view.pills = [
      { icon: 'ti-map-pin', text: '东京', tone: 'neutral' },
      { icon: 'ti-building-broadcast-tower', text: 'AS2516 KDDI', tone: 'neutral' },
      { icon: 'ti-world-off', text: '域名保护已开', tone: 'ok' }
    ];
    return view;
  }

  function tzRestartView() {
    return baseView();
  }

  var BUILDERS = {
    protected: protectedView,
    blocked: blockedView,
    checking: function () {
      return checkingView('正在检查…');
    },
    isolated: isolatedView,
    nodesktop: nodesktopView,
    'tools-empty': toolsEmptyView,
    'confirm-demo': confirmDemoView,
    'tz-ask': tzAskView,
    'tz-restart': tzRestartView,
    'auto-tz-disabled': protectedView,
    accounts: protectedView,
    'accounts-off': protectedView,
    'accounts-full': protectedView,
    'accounts-switching': protectedView,
    'accounts-rollback': protectedView,
    'accounts-rollback-demo': protectedView,
    'accounts-recovering': protectedView,
    'accounts-recovery-failed': protectedView,
      'accounts-recovery-admin': protectedView,
    'accounts-conflict': protectedView,
    'accounts-error': protectedView,
    'accounts-mismatch': protectedView,
    'accounts-verge': protectedView,
    'desktop-swap-off': protectedView,
    'desktop-swap-on': protectedView,
    'desktop-swap-switching': protectedView,
    'switch-tz-ask': protectedView,
    'switch-tz-unknown': protectedView,
    'switch-browser-verify': protectedView,
    'desktop-update': protectedView,
    'desktop-update-working': protectedView,
    'desktop-update-failed': protectedView,
    'kyc-running': protectedView,
    'kyc-ok': protectedView,
    'kyc-required': protectedView,
    'kyc-unknown': protectedView,
    'kyc-unrecognized': protectedView,
    'kyc-cooldown': protectedView,
    'kyc-changed': protectedView,
    'login-needed': protectedView,
    'login-done': protectedView,
    'identity-changed': protectedView,
    'identity-duplicate': protectedView,
    'identity-bound': protectedView,
    usage: protectedView,
    'usage-empty': protectedView,
    about: protectedView,
    legacy: protectedView
  };

  function hashName() {
    var name = (window.location.hash || '').replace(/^#/, '');
    return Object.prototype.hasOwnProperty.call(BUILDERS, name) ? name : 'protected';
  }

  function viewForHash() {
    return BUILDERS[hashName()]();
  }

  // W47: '更换线路来源…' (ids only; the backend keeps the paths).
  var lineSourcesState = { rereadText: '从 Mesl 重新读取线路', picker: null, items: [] };
  var LINE_SOURCE_ITEMS = [
    { id: 'app-0123456789ab-0', title: '从 Mesl 读取', detail: '登录后自动得到的线路', badge: '正在运行', available: true },
    { id: 'verge', title: '从 Clash Verge 读取', detail: '当前订阅：示例订阅', badge: null, available: true },
    { id: 'app-0123456789ab-2', title: '从 Clash for Windows 读取', detail: '当前订阅：示例订阅 B', badge: null, available: true },
    { id: 'app-0123456789ab-3', title: '从 Clash for Windows 读取', detail: '另一份订阅：示例订阅 A', badge: null, available: true }
  ];

  // W48: '#browsing-hint' shows the "别的浏览器可能打不开网页" notice.
  var browsingHintState = '别的浏览器可能打不开网页：系统代理指向一个已经关掉的代理软件';

  function pushView(view) {
    if (view && typeof view === 'object') {
      view.lineSources = clone(lineSourcesState);
      view.browsingHint = location.hash.indexOf('browsing-hint') >= 0 ? browsingHintState : null;
    }
    if (push) {
      push({ type: 'main', generation: GENERATION, view: clone(view) });
    }
  }

  function pushUsage(usage) {
    if (push) {
      push({ type: 'usage', usage: clone(usage) });
    }
  }

  function formatIsoDateDaysAgo(daysAgo) {
    var d = new Date();
    d.setDate(d.getDate() - daysAgo);
    function two(v) {
      return (v < 10 ? '0' : '') + v;
    }
    return d.getFullYear() + '-' + two(d.getMonth() + 1) + '-' + two(d.getDate());
  }

  function buildMockUsage(range) {
    var r = range === '30d' ? '30d' : (range === '7d' ? '7d' : 'today');
    var startDate = formatIsoDateDaysAgo(r === '30d' ? 29 : (r === '7d' ? 6 : 0));
    if (hashName() === 'usage-empty') {
      return {
        range: r,
        rangeStart: startDate + 'T00:00:00+08:00',
        traffic: {
          available: false,
          note: '正在统计…',
          groups: []
        },
        tokens: {
          available: false,
          reason: '这台电脑上还没有 Claude Code 的使用记录',
          totals: { input: 0, output: 0, cacheCreate: 0, cacheRead: 0, messages: 0 },
          models: [],
          days: []
        }
      };
    }

    var factor = r === '30d' ? 24 : (r === '7d' ? 6 : 1);
    var claudeApps = [
      { name: '专用浏览器', upload: 842000 * factor, download: 18450000 * factor },
      { name: 'Claude Desktop', upload: 512000 * factor, download: 9320000 * factor },
      { name: 'Claude Code', upload: 690000 * factor, download: 4180000 * factor }
    ];
    var claudeHosts = [
      { host: 'claude.ai', upload: 780000 * factor, download: 14200000 * factor },
      { host: 'api.anthropic.com', upload: 920000 * factor, download: 9850000 * factor },
      { host: 'a-cdn.claude.ai', upload: 140000 * factor, download: 5640000 * factor },
      { host: 'platform.claude.com', upload: 112000 * factor, download: 1420000 * factor },
      { host: 'statsig.anthropic.com', upload: 64000 * factor, download: 520000 * factor },
      { host: 'sentry.io', upload: 28000 * factor, download: 320000 * factor }
    ];
    var claudeUpload = 2044000 * factor;
    var claudeDownload = 31950000 * factor;

    var toolsApps = [
      { name: 'Cursor', upload: 420000 * factor, download: 6150000 * factor },
      { name: 'Visual Studio Code', upload: 180000 * factor, download: 2450000 * factor }
    ];
    var toolsHosts = [
      { host: 'api.cursor.sh', upload: 390000 * factor, download: 5200000 * factor },
      { host: 'registry.npmjs.org', upload: 210000 * factor, download: 3400000 * factor }
    ];

    var models = [
      {
        model: 'claude-opus-5-5',
        input: 8400 * factor,
        output: 3200 * factor,
        cacheCreate: 12600 * factor,
        cacheRead: 46800 * factor,
        messages: 38 * factor,
        cost: 0.16996 * factor
      },
      {
        model: 'claude-sonnet-4-5',
        input: 5200 * factor,
        output: 2100 * factor,
        cacheCreate: 6400 * factor,
        cacheRead: 29400 * factor,
        messages: 27 * factor,
        cost: 0.07992 * factor
      }
    ];
    var totals = {
      input: models[0].input + models[1].input,
      output: models[0].output + models[1].output,
      cacheCreate: models[0].cacheCreate + models[1].cacheCreate,
      cacheRead: models[0].cacheRead + models[1].cacheRead,
      messages: models[0].messages + models[1].messages,
      cost: models[0].cost + models[1].cost,
      costComplete: true
    };

    var days = [];
    var trafficDays = [];
    if (r === '7d' || r === '30d') {
      var weights = [0.65, 0.9, 1.35, 0.8, 1.15, 0.55, 1.0];
      var totalDays = r === '30d' ? 30 : 7;
      var i;
      for (i = 0; i < totalDays; i += 1) {
        var w = weights[i % weights.length];
        var dStr = formatIsoDateDaysAgo((totalDays - 1) - i);
        days.push({
          date: dStr,
          input: Math.round(13600 * w),
          output: Math.round(5300 * w),
          cacheCreate: Math.round(19000 * w),
          cacheRead: Math.round(76200 * w),
          cost: Math.round(25 * w) / 100
        });
        trafficDays.push({
          date: dStr,
          claudeUpload: Math.round(2044000 * w),
          claudeDownload: Math.round(31950000 * w),
          totalUpload: Math.round(2644000 * w),
          totalDownload: Math.round(40550000 * w)
        });
      }
    }

    return {
      range: r,
      rangeStart: startDate + 'T00:00:00+08:00',
      traffic: {
        available: true,
        note: 'Aegis 启动前已有的连接不计入',
        recordedDays: r === '30d' ? 30 : (r === '7d' ? 7 : 1),
        days: trafficDays,
        groups: [
          {
            id: 'claude',
            title: 'Claude',
            upload: claudeUpload,
            download: claudeDownload,
            apps: claudeApps,
            hosts: claudeHosts,
            exits: [{ name: '东京 01', upload: claudeUpload, download: claudeDownload }]
          },
          {
            id: 'tools',
            title: '开发工具',
            upload: 600000 * factor,
            download: 8600000 * factor,
            apps: toolsApps,
            hosts: toolsHosts,
            exits: [{ name: '直连', upload: 600000 * factor, download: 8600000 * factor }]
          },
          {
            id: 'other',
            title: '其他应用',
            upload: 0,
            download: 0,
            apps: [],
            hosts: [],
            exits: []
          }
        ]
      },
      tokens: {
        available: true,
        reason: null,
        totals: totals,
        models: models,
        days: days,
        pricingAsOf: '2026-11-17'
      }
    };
  }

  function emitReply(reply) {
    if (window.AegMain && typeof window.AegMain.reply === 'function') {
      window.AegMain.reply(reply);
    }
    if (push) {
      push({ type: 'reply', reply: reply });
    }
  }

  function replyOk() {
    emitReply({ ok: true });
  }

  function clearBusyTimer() {
    if (busyTimer) {
      window.clearTimeout(busyTimer);
      busyTimer = 0;
    }
  }

  function clearDemoTimer() {
    if (demoConfirmTimer) {
      window.clearTimeout(demoConfirmTimer);
      demoConfirmTimer = 0;
    }
  }

  function scheduleDemoConfirm() {
    clearDemoTimer();
    if (hashName() !== 'confirm-demo' || demoConfirmShown) {
      return;
    }
    demoConfirmTimer = window.setTimeout(function () {
      demoConfirmTimer = 0;
      if (hashName() !== 'confirm-demo' || demoConfirmShown) {
        return;
      }
      demoConfirmShown = true;
      if (window.AegMain && typeof window.AegMain.confirm === 'function') {
        window.AegMain.confirm({
          type: 'confirm',
          id: DEMO_CONFIRM_ID,
          title: '这条线路可能不稳定',
          text: DEMO_CONFIRM_TEXT,
          okText: '仍然继续',
          cancelText: '取消',
          tone: 'warning'
        });
      }
    }, 1000);
  }

  function startBusy(label) {
    clearBusyTimer();
    pushView(checkingView(label));
    busyTimer = window.setTimeout(function () {
      busyTimer = 0;
      if (hashName() === 'protected') {
        pushView(protectedView());
      } else {
        window.location.hash = 'protected';
      }
    }, BUSY_DELAY);
  }

  function scheduleRollbackDemo() {
    clearSwitchTimer();
    if (hashName() !== 'accounts-rollback-demo' || !accountsState) {
      return;
    }
    var idx = 1;
    function stepNext() {
      if (hashName() !== 'accounts-rollback-demo' || !accountsState) {
        return;
      }
      if (idx < ROLLBACK_SEQUENCE.length) {
        var current = ROLLBACK_SEQUENCE[idx];
        accountsState.switching = {
          to: 'acc-2',
          step: current.step,
          message: current.message
        };
        pushView(viewForHash());
        idx += 1;
        switchTimer = window.setTimeout(stepNext, 800);
        return;
      }
      switchTimer = 0;
      accountsState.switching = null;
      accountsState.lastError = {
        step: 'browser',
        message: '浏览器没有按时启动',
        at: formatClockHHmm()
      };
      pushView(viewForHash());
    }
    switchTimer = window.setTimeout(stepNext, 800);
  }

  function onHashChange() {
    clearBusyTimer();
    clearDemoTimer();
    resetTimeZone();
    resetDesktopUpdate();
    resetAccounts();
    resetKyc();
    pushView(viewForHash());
    if (hashName() === 'usage' || hashName() === 'usage-empty') {
      pushUsage(buildMockUsage('today'));
    }
    scheduleDemoConfirm();
    scheduleRollbackDemo();
  }

  function start(pushFn) {
    if (typeof pushFn !== 'function') {
      return;
    }
    push = pushFn;
    window.addEventListener('hashchange', onHashChange);
    resetTimeZone();
    resetDesktopUpdate();
    resetAccounts();
    resetKyc();
    pushView(viewForHash());
    if (hashName() === 'usage' || hashName() === 'usage-empty') {
      pushUsage(buildMockUsage('today'));
    }
    scheduleDemoConfirm();
    scheduleRollbackDemo();
  }

  function startMockSwitch(targetId, openDesktop, timeZoneChoice) {
    clearSwitchTimer();
    clearPrepareSwitchTimer();
    clearKycTimer();
    clearLoginTimer();
    if (kycState) {
      kycState.running = false;
    }
    var useDesktop = !!(accountsState && accountsState.desktopSwap && accountsState.desktopSwap.enabled === true);
    var sequence = useDesktop
      ? (openDesktop === false
        ? SWITCH_SEQUENCE_DESKTOP.slice(0, 8)
        : SWITCH_SEQUENCE_DESKTOP)
      : SWITCH_SEQUENCE;
    var targetAcc = findMockAccount(targetId);
    var switchTzMode = '';
    if (timeZoneChoice === 'switch' || timeZoneChoice === 'keep') {
      switchTzMode = timeZoneChoice;
    } else if (targetAcc && targetAcc.timeZone && targetAcc.timeZone.sameOffset === true) {
      switchTzMode = 'auto';
    }
    var stepIndex = 0;

    function advance() {
      if (!accountsState) {
        return;
      }
      if (stepIndex < sequence.length) {
        var current = sequence[stepIndex];
        var sw = {
          to: targetId,
          step: current.step,
          message: current.message
        };
        if (switchTzMode) {
          sw.timeZone = switchTzMode;
        }
        if (current.step === 'verify') {
          sw.hint = '正在核验专用浏览器，约 30 秒，请先不要关闭它';
        }
        accountsState.switching = sw;
        pushView(viewForHash());
        stepIndex += 1;
        switchTimer = window.setTimeout(advance, 600);
        return;
      }
      switchTimer = 0;
      accountsState.previous = accountsState.active;
      accountsState.active = targetId;
      accountsState.switching = null;
      accountsState.lastError = null;
      accountsState.consistency = 'ok';
      accountsState.consistencyMessage = null;
      var nextActive = findMockAccount(targetId);
      if (useDesktop && nextActive && nextActive.desktop === 'new') {
        nextActive.desktop = 'own';
      }
      if (nextActive && nextActive.timeZone && (switchTzMode === 'switch' || switchTzMode === 'auto')) {
        var nextTargetTz = nextActive.timeZone.target;
        if (Array.isArray(accountsState.items)) {
          accountsState.items.forEach(function (accItem) {
            if (accItem.timeZone && typeof accItem.timeZone === 'object') {
              accItem.timeZone.sameOffset = accItem.timeZone.target === nextTargetTz;
            }
          });
        }
      }
      if (kycState && nextActive && Object.prototype.hasOwnProperty.call(nextActive, 'loggedIn')) {
        kycState.loggedIn = nextActive.loggedIn;
        if (nextActive.loggedIn === false) {
          kycState.available = false;
          kycState.reason = '请先登录 Claude';
        } else if (kycState.reason === '请先登录 Claude') {
          kycState.available = true;
          kycState.reason = null;
        }
      }
      pushView(viewForHash());
      replyOk();
    }

    advance();
  }

  function handle(kind, args) {
    var values = args || {};

    if (kind === 'recheck') {
      startBusy('正在检查…');
      return;
    }

    if (kind === 'repair') {
      startBusy('正在修复…');
      return;
    }

    if (kind === 'setMonitor') {
      monitorOn = values.on === 'true';
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'addToolProgram') {
      addRandomProgram(mockTools());
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'removeToolProgram') {
      var path = typeof values.path === 'string' ? values.path : '';
      var tools = mockTools();
      tools.programs = tools.programs.filter(function (program) {
        return program.path.toLowerCase() !== path.toLowerCase();
      });
      refreshTools(tools);
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'launchToolProgram' || kind === 'openToolsTerminal' || kind === 'copyToolsProxy' || kind === 'setAccountsEnabled') {
      replyOk();
      return;
    }

    if (kind === 'listToolCandidates') {
      var pickerTools = mockTools();
      pickerTools.picker = { state: 'loading', id: null, items: [] };
      pushView(viewForHash());
      setTimeout(function () {
        pickerTools.picker = { state: 'ready', id: 'a1b2c3d4e5f6', items: clone(PICKER_ITEMS) };
        pushView(viewForHash());
      }, 800);
      replyOk();
      return;
    }

    if (kind === 'addToolCandidate') {
      var addTools = mockTools();
      var picked = PICKER_ITEMS[Number(values.index)];
      if (picked && !picked.added && addTools.programs.length < addTools.max) {
        picked.added = true;
        addTools.programs.push({ path: picked.path, name: picked.name, exists: true });
        refreshTools(addTools);
        if (addTools.picker) {
          addTools.picker = { state: 'ready', id: 'a1b2c3d4e5f6', items: clone(PICKER_ITEMS) };
        }
      }
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'setToolsRestrict') {
      var restrictTools = mockTools();
      restrictTools.restrict = values.on === 'true' && restrictTools.programs.length > 0;
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'dismissAutoTimeZoneNotice') {
      tzState.autoDisabledNotice = false;
      pushView(viewForHash());
      emitReply({ ok: true });
      return;
    }
    // W48: the repair window is native; the mock only shows / hides the notice.
    if (kind === 'menu' && values.action === 'dismissBrowsingHint') {
      browsingHintState = null;
      pushView(viewForHash());
      emitReply({ ok: true });
      return;
    }
    if (kind === 'menu' && values.action === 'changeLineSource') {
      lineSourcesState = { rereadText: lineSourcesState.rereadText, picker: 'loading', items: [] };
      pushView(viewForHash());
      setTimeout(function () {
        lineSourcesState = { rereadText: lineSourcesState.rereadText, picker: 'ready', items: clone(LINE_SOURCE_ITEMS) };
        pushView(viewForHash());
      }, 600);
      replyOk();
      return;
    }
    if (kind === 'chooseLineSource') {
      var picked = LINE_SOURCE_ITEMS.filter(function (item) { return item.id === values.source; })[0];
      if (picked) {
        lineSourcesState = { rereadText: '从 ' + picked.title.replace(/^从 | 读取$/g, '') + ' 重新读取线路', picker: null, items: [] };
      }
      pushView(viewForHash());
      replyOk();
      return;
    }
    if (kind === 'menu' && values.action === 'reinstallBrowser') {
      if (accountsState) {
        accountsState.lastError = null;
        accountsState.recoveryFailed = false;
        accountsState.recovering = false;
      }
      pushView(viewForHash());
      replyOk();
      return;
    }
    if (kind === 'menu' && values.action === 'restoreAutoTimeZone') {
      tzState = { state: 'autoTimeZone', current: '北京', target: '东京', mode: 'off', automatic: true,
        autoDisabledNotice: false, autoTimeZoneOriginal: false };
      pushView(viewForHash());
      emitReply({ ok: true });
      return;
    }
    if (kind === 'setTimeZoneChoice') {
      if (!tzState) {
        tzState = defaultTimeZoneForHash(hashName());
      }
      if (values.choice === 'accept') {
        tzChoice = 'accept';
        var target = tzState.target || '东京';
        tzState = {
          state: 'switched',
          current: target,
          target: target,
          clockChanges: false,
          restartDesktop: false,
          mode: 'auto'
        };
      } else if (values.choice === 'decline') {
        tzChoice = 'decline';
        tzState = {
          state: 'declined',
          current: '北京',
          target: tzState.target || '东京',
          clockChanges: true,
          restartDesktop: false,
          mode: 'auto'
        };
      }
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'setTimeZoneMode') {
      if (!tzState) {
        tzState = defaultTimeZoneForHash(hashName());
      }
      if (values.mode === 'off') {
        tzState = {
          state: 'off',
          current: '北京',
          target: tzState.target || '台北',
          clockChanges: (tzState.target || '台北') !== '北京',
          restartDesktop: false,
          mode: 'off'
        };
      } else if (values.mode === 'auto') {
        var name = hashName();
        if (name === 'tz-ask' && tzChoice === 'accept') {
          tzState = {
            state: 'switched',
            current: '东京',
            target: '东京',
            clockChanges: false,
            restartDesktop: false,
            mode: 'auto'
          };
        } else if (name === 'tz-ask' && tzChoice === 'decline') {
          tzState = {
            state: 'declined',
            current: '北京',
            target: '东京',
            clockChanges: true,
            restartDesktop: false,
            mode: 'auto'
          };
        } else {
          tzState = defaultTimeZoneForHash(name);
        }
      }
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'confirmReply') {
      var id = typeof values.id === 'string' ? values.id : '';
      var ok = values.ok === 'true';
      demoReplies.push(stamp() + ' 确认回复：' + (ok ? '确定' : '取消') + '（id=' + id + '）');
      if (hashName() === 'confirm-demo') {
        pushView(viewForHash());
      }
      return;
    }

    if (kind === 'enableAccounts') {
      if (!accountsState || !accountsState.available) {
        emitReply({ ok: false, message: '当前模式不支持多账号' });
        return;
      }
      var enableName = typeof values.name === 'string' ? values.name.trim() : '';
      if (!enableName || enableName.length > 20) {
        emitReply({ ok: false, message: '账号名称需要 1 到 20 个字符' });
        return;
      }
      accountsState.enabled = true;
      accountsState.active = 'acc-1';
      accountsState.previous = null;
      accountsState.items = [
        {
          id: 'acc-1',
          name: enableName,
          color: ACCOUNT_COLORS[0],
          isOwner: true,
          line: '台湾线路 A3|示例',
          lines: ['台湾线路 A3|示例'],
          backups: [],
          exitRegion: '台湾',
          exitSummary: '台湾 · 示例运营商',
          lineValid: true,
          loggedIn: kycState && typeof kycState.loggedIn === 'boolean' ? kycState.loggedIn : true,
          sharedWith: []
        }
      ];
      recomputeLines(accountsState);
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'testAccountLines') {
      if (!accountsState || !accountsState.available) {
        emitReply({ ok: false, error: '当前模式不支持多账号' });
        return;
      }
      var testLineList = parseMockLinesArg(values);
      if (testLineList.length === 0) {
        emitReply({ ok: false, error: '请先选择要测试的线路' });
        return;
      }
      var missingTestLine = testLineList.some(function (name) {
        return !findMockAccountLine(name);
      });
      if (missingTestLine) {
        emitReply({ ok: false, error: '找不到指定的线路' });
        return;
      }
      clearLineTestTimer();
      var testIdx = 0;
      var testResults = [];

      function stepLineTest() {
        lineTestTimer = 0;
        if (!accountsState || testIdx >= testLineList.length) {
          return;
        }
        var currentName = testLineList[testIdx];
        var targetLine = findMockAccountLine(currentName);
        if (!targetLine) {
          emitReply({ ok: false, error: '找不到指定的线路' });
          return;
        }
        var singleReply = runSingleMockLineTest(targetLine);
        /* 与后端一致：lines 的每一项是 { name, test: {...} }。 */
        testResults.push({
          name: currentName,
          test: {
            ok: singleReply.ok,
            latencyMs: singleReply.latencyMs,
            country: singleReply.country,
            countryName: singleReply.countryName,
            asn: singleReply.asn,
            org: singleReply.org,
            error: singleReply.error
          }
        });
        pushView(viewForHash());
        testIdx += 1;
        if (testIdx < testLineList.length) {
          lineTestTimer = window.setTimeout(stepLineTest, 800);
          return;
        }
        var allPassed = testResults.every(function (item) { return item.test.ok === true; });
        emitReply({
          ok: allPassed,
          lines: testResults,
          message: allPassed ? null : '部分线路测试未通过'
        });
      }

      lineTestTimer = window.setTimeout(stepLineTest, 800);
      return;
    }

    if (kind === 'testAccountLine') {
      var testLineName = typeof values.line === 'string' ? values.line.trim() : '';
      if (!accountsState || !accountsState.available) {
        emitReply({ ok: false, error: '当前模式不支持多账号' });
        return;
      }
      if (!testLineName || !findMockAccountLine(testLineName)) {
        emitReply({ ok: false, error: '找不到指定的线路' });
        return;
      }
      clearLineTestTimer();
      lineTestTimer = window.setTimeout(function () {
        lineTestTimer = 0;
        var targetLine = findMockAccountLine(testLineName);
        if (!targetLine) {
          emitReply({ ok: false, error: '找不到指定的线路' });
          return;
        }
        var reply = runSingleMockLineTest(targetLine);
        pushView(viewForHash());
        emitReply(reply);
      }, 800);
      return;
    }

    if (kind === 'addAccount') {
      if (!accountsState || !accountsState.available || !accountsState.enabled) {
        emitReply({ ok: false, message: '多账号尚未启用' });
        return;
      }
      var addName = typeof values.name === 'string' ? values.name.trim() : '';
      var addLines = parseMockLinesArg(values);
      if (!addName || addName.length > 20 || addLines.length === 0) {
        emitReply({ ok: false, message: '请填写有效的账号名称与线路' });
        return;
      }
      var addLineObjs = [];
      var untestedAdd = [];
      var hasMissingAdd = false;
      addLines.forEach(function (name) {
        var obj = findMockAccountLine(name);
        if (!obj) {
          hasMissingAdd = true;
          return;
        }
        addLineObjs.push(obj);
        if (!obj.test || obj.test.ok !== true) {
          untestedAdd.push(name);
        }
      });
      if (hasMissingAdd) {
        emitReply({ ok: false, message: '找不到指定的线路' });
        return;
      }
      if (untestedAdd.length > 0) {
        emitReply({
          ok: false,
          code: 'needLineTest',
          untested: untestedAdd,
          message: '所选线路需要先测试通过'
        });
        return;
      }
      var sharedByAdd = accountsState.items.filter(function (item) {
        var existing = getAccountLineList(item);
        return addLines.some(function (name) {
          return existing.indexOf(name) >= 0;
        });
      }).map(function (item) {
        return item.name;
      });
      if (sharedByAdd.length > 0 && values.ackShared !== 'true') {
        emitReply({
          ok: false,
          code: 'sharedExitConfirm',
          sharedWith: sharedByAdd,
          message: '所选线路与其他账号共用出口'
        });
        return;
      }
      var newIdx = nextAccountId++;
      var newAcc = {
        id: 'acc-' + newIdx,
        name: addName,
        color: ACCOUNT_COLORS[(newIdx - 1) % ACCOUNT_COLORS.length],
        isOwner: false,
        line: addLines[0],
        lines: addLines,
        backups: addLines.slice(1),
        exitRegion: (addLineObjs[0].test && addLineObjs[0].test.countryName) || inferExitRegion(addLines[0]),
        exitSummary: buildMockExitSummary(addLineObjs, addLines[0]),
        lineValid: true,
        loggedIn: false,
        sharedWith: []
      };
      if (accountsState.desktopSwap) {
        newAcc.desktop = accountsState.desktopSwap.enabled ? 'new' : 'owner-only';
      }
      accountsState.items.push(newAcc);
      recomputeShared(accountsState.items);
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'renameAccount') {
      var renameTarget = findMockAccount(values.id);
      var nextName = typeof values.name === 'string' ? values.name.trim() : '';
      if (!renameTarget || !nextName || nextName.length > 20) {
        emitReply({ ok: false, message: '无法重命名该账号' });
        return;
      }
      renameTarget.name = nextName;
      recomputeShared(accountsState.items);
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'setAccountLine') {
      var lineTarget = findMockAccount(values.id);
      var nextLines = parseMockLinesArg(values);
      if (!lineTarget || nextLines.length === 0) {
        emitReply({ ok: false, message: '请输入有效的线路名称' });
        return;
      }
      var nextLineObjs = [];
      var untestedEdit = [];
      var hasMissingEdit = false;
      nextLines.forEach(function (name) {
        var obj = findMockAccountLine(name);
        if (!obj) {
          hasMissingEdit = true;
          return;
        }
        nextLineObjs.push(obj);
        if (!obj.test || obj.test.ok !== true) {
          untestedEdit.push(name);
        }
      });
      if (hasMissingEdit) {
        emitReply({ ok: false, message: '找不到指定的线路' });
        return;
      }
      if (untestedEdit.length > 0) {
        emitReply({
          ok: false,
          code: 'needLineTest',
          untested: untestedEdit,
          message: '所选线路需要先测试通过'
        });
        return;
      }
      var sharedByLine = accountsState.items.filter(function (item) {
        if (item.id === lineTarget.id) {
          return false;
        }
        var existing = getAccountLineList(item);
        return nextLines.some(function (name) {
          return existing.indexOf(name) >= 0;
        });
      }).map(function (item) {
        return item.name;
      });
      if (sharedByLine.length > 0 && values.ackShared !== 'true') {
        emitReply({
          ok: false,
          code: 'sharedExitConfirm',
          sharedWith: sharedByLine,
          message: '所选线路与其他账号共用出口'
        });
        return;
      }
      lineTarget.line = nextLines[0];
      lineTarget.lines = nextLines;
      lineTarget.backups = nextLines.slice(1);
      lineTarget.exitRegion = (nextLineObjs[0].test && nextLineObjs[0].test.countryName) || inferExitRegion(nextLines[0]);
      lineTarget.exitSummary = buildMockExitSummary(nextLineObjs, nextLines[0]);
      lineTarget.lineValid = true;
      recomputeShared(accountsState.items);
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'setDesktopSwap') {
      if (!accountsState || !accountsState.desktopSwap) {
        emitReply({ ok: false, message: '当前模式不支持 Desktop 工作区切换' });
        return;
      }
      var turnOn = values.on === 'true';
      if (turnOn && accountsState.desktopSwap.experimentsPassed !== true) {
        emitReply({ ok: false, message: '需要先完成虚拟机实验' });
        return;
      }
      if (turnOn && accountsState.desktopSwap.available === false) {
        emitReply({ ok: false, message: accountsState.desktopSwap.reason || '当前不可用' });
        return;
      }
      accountsState.desktopSwap.enabled = turnOn;
      if (Array.isArray(accountsState.items)) {
        accountsState.items.forEach(function (item) {
          if (turnOn) {
            if (item.desktop !== 'own') {
              item.desktop = item.isOwner ? 'own' : 'new';
            }
          } else if (!item.isOwner) {
            item.desktop = 'owner-only';
          }
        });
      }
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'prepareSwitch') {
      clearPrepareSwitchTimer();
      var prepTarget = findMockAccount(values.id);
      if (!prepTarget || prepTarget.lineValid === false || prepTarget.id === accountsState.active) {
        emitReply({ ok: false, timeZone: null, message: '当前不能切换到该账号' });
        return;
      }
      if (prepTarget.timeZone && typeof prepTarget.timeZone === 'object') {
        emitReply({
          ok: true,
          timeZone: clone(prepTarget.timeZone),
          message: null
        });
        return;
      }
      var prepId = prepTarget.id;
      prepareSwitchTimer = window.setTimeout(function () {
        prepareSwitchTimer = 0;
        var latestTarget = findMockAccount(prepId);
        if (!latestTarget) {
          emitReply({ ok: false, timeZone: null, message: '找不到目标账号' });
          return;
        }
        var tokyoTz = {
          target: 'Tokyo Standard Time',
          display: '(UTC+09:00) 大阪，札幌，东京',
          sameOffset: false
        };
        latestTarget.timeZone = tokyoTz;
        pushView(viewForHash());
        emitReply({
          ok: true,
          timeZone: clone(tokyoTz),
          message: null
        });
      }, 1500);
      return;
    }

    if (kind === 'switchAccount') {
      var switchTarget = findMockAccount(values.id);
      if (!switchTarget || switchTarget.lineValid === false || switchTarget.id === accountsState.active) {
        emitReply({ ok: false, message: '当前不能切换到该账号' });
        return;
      }
      if (switchTarget.identity && switchTarget.identity.state === 'changed') {
        emitReply({ ok: false, code: 'identity-changed', message: '这个资料里登录的 Claude 账号和之前绑定的不同，请确认后再切换' });
        return;
      }
      if (switchTarget.identity && switchTarget.identity.state === 'duplicate') {
        var dupName = switchTarget.identity.duplicateWith || '另一个账号';
        emitReply({ ok: false, code: 'identity-duplicate', message: '同一个 Claude 账号登录在「' + switchTarget.name + '」和「' + dupName + '」两个资料里，会从两个出口出现，请先在其中一个里退出' });
        return;
      }
      var openDesktop = values.openDesktop !== 'false';
      var timeZoneChoice = typeof values.timeZone === 'string' ? values.timeZone : '';
      startMockSwitch(switchTarget.id, openDesktop, timeZoneChoice);
      return;
    }

    if (kind === 'confirmIdentity') {
      var confirmTarget = findMockAccount(values.id);
      if (!confirmTarget) {
        emitReply({ ok: false, message: '找不到这个账号' });
        return;
      }
      if (confirmTarget.identity && confirmTarget.identity.state === 'duplicate') {
        emitReply({ ok: false, code: 'identity-duplicate', message: '与其他资料登录了同一个 Claude 账号，不能直接绑定' });
        return;
      }
      confirmTarget.identity = { state: 'bound', duplicateWith: null };
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'removeAccount') {
      var removeTarget = findMockAccount(values.id);
      if (!removeTarget || removeTarget.id === accountsState.active || removeTarget.isOwner) {
        emitReply({ ok: false, message: '该账号当前不能删除' });
        return;
      }
      accountsState.items = accountsState.items.filter(function (item) {
        return item.id !== removeTarget.id;
      });
      if (accountsState.previous === removeTarget.id) {
        accountsState.previous = null;
      }
      recomputeShared(accountsState.items);
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'openAccountLogin') {
      clearLoginTimer();
      replyOk();
      loginTimer = window.setTimeout(function () {
        loginTimer = 0;
        if (accountsState && accountsState.enabled && Array.isArray(accountsState.items)) {
          var activeItem = findMockAccount(accountsState.active);
          if (activeItem) {
            activeItem.loggedIn = true;
          }
        }
        if (kycState) {
          kycState.loggedIn = true;
          if (kycState.reason === '请先登录 Claude') {
            kycState.available = true;
            kycState.reason = null;
          }
        }
        pushView(viewForHash());
      }, 1000);
      return;
    }

    if (kind === 'openKyc') {
      replyOk();
      return;
    }

    if (kind === 'checkKyc') {
      if (!kycState || kycState.available === false) {
        emitReply({ ok: false, message: (kycState && kycState.reason) || '当前不能检查 KYC 状态' });
        return;
      }
      if (kycState.running) {
        replyOk();
        return;
      }
      clearKycTimer();
      kycState.running = true;
      pushView(viewForHash());
      replyOk();
      kycTimer = window.setTimeout(function () {
        kycTimer = 0;
        if (!kycState) {
          return;
        }
        var choices = [
          {
            status: 'ok',
            label: '无需 KYC',
            detail: 'not_required',
            checkedAt: formatKycTime(),
            accountChanged: false
          },
          {
            status: 'required',
            label: '需要 KYC',
            detail: 'required',
            checkedAt: formatKycTime(),
            accountChanged: false
          },
          {
            status: 'unknown',
            label: '无法读取',
            detail: '未登录',
            checkedAt: formatKycTime(),
            accountChanged: false
          }
        ];
        kycState.running = false;
        kycState.result = choices[Math.floor(Math.random() * choices.length)];
        pushView(viewForHash());
      }, 1500);
      return;
    }

    if (kind === 'cancelKyc') {
      clearKycTimer();
      if (kycState) {
        kycState.running = false;
      }
      pushView(viewForHash());
      replyOk();
      return;
    }

    if (kind === 'retryAccountRecovery') {
      clearRecoveryTimer();
      if (!accountsState) {
        replyOk();
        return;
      }
      accountsState.recoveryFailed = false;
      accountsState.lastError = null;
      accountsState.switching = null;
      accountsState.recovering = true;
      pushView(viewForHash());
      recoveryTimer = window.setTimeout(function () {
        recoveryTimer = 0;
        if (!accountsState) {
          return;
        }
        accountsState.recovering = false;
        accountsState.switching = null;
        accountsState.lastError = null;
        pushView(viewForHash());
        replyOk();
      }, 1200);
      return;
    }

    if (kind === 'resyncAccount') {
      if (accountsState) {
        accountsState.consistency = 'ok';
        accountsState.consistencyMessage = null;
        pushView(viewForHash());
      }
      replyOk();
      return;
    }

    if (kind === 'getUsage') {
      pushUsage(buildMockUsage(values.range));
      replyOk();
      return;
    }

    if (kind === 'reauthorizeDesktop') {
      clearDesktopUpdateTimer();
      if (!desktopUpdateState) {
        replyOk();
        return;
      }
      desktopUpdateState.state = 'working';
      pushView(viewForHash());
      desktopUpdateTimer = window.setTimeout(function () {
        desktopUpdateTimer = 0;
        desktopUpdateState = null;
        pushView(viewForHash());
        replyOk();
      }, 1200);
      return;
    }

    replyOk();
  }

  window.AegMock = {
    start: start,
    handle: handle
  };
}());
