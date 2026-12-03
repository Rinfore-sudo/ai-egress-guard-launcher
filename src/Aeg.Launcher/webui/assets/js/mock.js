(function () {
  'use strict';

  function sevenSources() {
    return [
      { id: 'app-0123456789ab-0', title: '从 Mesl 读取', detail: '登录后自动得到的线路', available: true, badge: '正在运行' },
      { id: 'verge', title: '从 Clash Verge 读取', detail: '当前订阅：示例订阅', available: true, badge: null },
      { id: 'app-0123456789ab-2', title: 'Clash Verge 的其他订阅', detail: '还有 2 份订阅', available: true, badge: null },
      { id: 'app-0123456789ab-3', title: '从 Clash for Windows 读取', detail: '当前订阅：示例订阅 B', available: true, badge: null },
      { id: 'app-0123456789ab-4', title: 'Clash for Windows 的其他订阅', detail: '还有 1 份订阅', available: true, badge: null },
      { id: 'subscription', title: '粘贴订阅链接', detail: '机场后台里的"订阅地址"', available: true, badge: null },
      { id: 'file', title: '选择配置文件', detail: '.yaml 格式的配置文件', available: true, badge: null }
    ];
  }

  var GENERATION = 1;
  var protectionTimer = 0;
  var retestTimer = 0;
  var push = null;

  var views = {
    check: {
      step: 'check',
      note: '到目前为止没有改动你的电脑',
      check: {
        issues: [
          {
            code: 'NEED_CLOSE_DESKTOP',
            title: 'Claude 桌面版正在运行',
            detail: '开启保护前需要先关掉它，设置完会帮你重新打开。',
            fixLabel: '帮我关闭',
            level: 'block'
          },
          {
            code: 'TIME_SKEW',
            title: '电脑时间慢了 12 分钟',
            detail: '时间不准会导致网站打不开。在 Windows 设置里打开"自动设置时间"就好。',
            fixLabel: '打开时间设置',
            level: 'hint'
          }
        ],
        blocked: true,
        okCount: 12
      }
    },

    'check-running': {
      step: 'check',
      note: '正在检查电脑……',
      check: {
        issues: [],
        okCount: 0,
        running: true
      }
    },

    line: {
      step: 'line',
      note: '到目前为止没有改动你的电脑',
      line: {
        sources: [
          { id: 'app-0123456789ab-0', title: '从 Mesl 读取', detail: '登录后自动得到的线路', available: true, badge: '正在运行' },
          { id: 'verge', title: '从 Clash Verge 读取', detail: '当前订阅：示例订阅', available: true, badge: null },
          { id: 'app-0123456789ab-2', title: '从 Clash for Windows 读取', detail: '当前订阅：示例订阅 B', available: true, badge: null },
          { id: 'app-0123456789ab-3', title: '从 Clash for Windows 读取', detail: '另一份订阅：示例订阅 A', available: true, badge: null },
          {
            id: 'subscription',
            title: '粘贴订阅链接',
            detail: '机场后台里的"订阅地址"',
            available: true,
            badge: null
          },
          {
            id: 'file',
            title: '选择配置文件',
            detail: '.yaml 格式的配置文件',
            available: true,
            badge: null
          }
        ],
        selectedSource: 'app-0123456789ab-0',
        testing: null,
        recommended: null,
        chooser: null
      }
    },

    'line-testing': {
      step: 'line',
      note: '到目前为止没有改动你的电脑',
      line: {
        sources: [
          { id: 'app-0123456789ab-0', title: '从 Mesl 读取', detail: '登录后自动得到的线路', available: true, badge: '正在运行' },
          { id: 'verge', title: '从 Clash Verge 读取', detail: '当前订阅：示例订阅', available: true, badge: null },
          { id: 'app-0123456789ab-2', title: '从 Clash for Windows 读取', detail: '当前订阅：示例订阅 B', available: true, badge: null },
          { id: 'app-0123456789ab-3', title: '从 Clash for Windows 读取', detail: '另一份订阅：示例订阅 A', available: true, badge: null },
          {
            id: 'subscription',
            title: '粘贴订阅链接',
            detail: '机场后台里的"订阅地址"',
            available: true,
            badge: null
          },
          {
            id: 'file',
            title: '选择配置文件',
            detail: '.yaml 格式的配置文件',
            available: true,
            badge: null
          }
        ],
        selectedSource: 'app-0123456789ab-0',
        testing: { done: 12, total: 38 },
        recommended: null,
        chooser: null
      }
    },

    /* W49 preview: seven source cards, the "preparing" state and a failure reason in the status bar. */
    'line-preparing': {
      step: 'line',
      note: '到目前为止没有改动你的电脑',
      line: { sources: sevenSources(), selectedSource: 'verge', testing: null, preparing: true, recommended: null, chooser: null }
    },

    'line-failed': {
      step: 'line',
      note: '到目前为止没有改动你的电脑',
      line: { sources: sevenSources(), selectedSource: null, testing: null, recommended: null, chooser: null,
        error: '读不到 Clash Verge 的线路：连接线路服务器超时。如果电脑上开着别的代理软件的 TUN 模式，先关掉再试。' }
    },

    protect: {
      step: 'protect',
      note: '点"开启保护"后才会请求授权'
    },

    working: {
      step: 'working',
      note: '正在开启保护，请不要关闭窗口',
      progress: {
        items: [
          { label: '准备组件', state: 'done', seconds: 3 },
          { label: '写入保护规则', state: 'running', seconds: 5 },
          { label: '检查系统设置', state: 'pending', seconds: 0 },
          { label: '打开专用浏览器', state: 'pending', seconds: 0 }
        ]
      }
    },

    failed: {
      step: 'failed',
      note: '刚才的操作已经停止，你的电脑没有被改动',
      failure: {
        what: '写入保护规则时被安全软件拦截',
        safe: '你的电脑没有被改动，Claude 暂时不能用',
        action: '点"重试"，或复制求助信息发给帮你安装的人',
        actionLabel: '重试'
      }
    },

    login: {
      step: 'login',
      note: '保护已开启 · 随时可在主界面解除'
    }
  };

  var REGION_ORDER = ['JP', 'US'];
  var REGION_NAMES = { JP: '日本', US: '美国' };
  var MAX_LINES = 5;
  var mockLines = {
    JP: [
      { name: '东京 2', latencyMs: 86, asn: 'AS2516', org: 'KDDI' },
      { name: '东京 5', latencyMs: 120, asn: 'AS2516', org: 'KDDI' },
      { name: '大阪 1', latencyMs: 138, asn: 'AS4713', org: 'NTT' },
      { name: '东京 9', latencyMs: null, asn: null, org: null }
    ],
    US: [
      { name: '洛杉矶 1', latencyMs: 152, asn: 'AS7922', org: 'Comcast' },
      { name: '圣何塞 3', latencyMs: 168, asn: 'AS13335', org: 'Cloudflare' },
      { name: '西雅图 2', latencyMs: 191, asn: 'AS209', org: 'CenturyLink' }
    ]
  };
  var mockRegion = 'JP';
  var mockChosen = { JP: defaultChosen('JP'), US: defaultChosen('US') };

  function defaultChosen(region) {
    return mockLines[region].slice(0, 2).map(function (line) {
      return line.name;
    });
  }

  function chooserView() {
    var chosen = mockChosen[mockRegion];
    var lines = mockLines[mockRegion].map(function (line) {
      var index = chosen.indexOf(line.name);
      return {
        name: line.name,
        latencyMs: line.latencyMs,
        asn: line.asn,
        org: line.org,
        chosen: index >= 0,
        order: index >= 0 ? index + 1 : null
      };
    });
    lines.sort(function (a, b) {
      if (a.chosen && b.chosen) {
        return a.order - b.order;
      }
      if (a.chosen !== b.chosen) {
        return a.chosen ? -1 : 1;
      }
      var left = a.latencyMs === null ? Infinity : a.latencyMs;
      var right = b.latencyMs === null ? Infinity : b.latencyMs;
      if (left !== right) {
        return left - right;
      }
      return a.name < b.name ? -1 : (a.name > b.name ? 1 : 0);
    });
    return {
      region: mockRegion,
      regions: REGION_ORDER.map(function (code) {
        return { code: code, name: REGION_NAMES[code], count: mockLines[code].length };
      }),
      lines: lines,
      max: MAX_LINES
    };
  }

  function recommendedView() {
    var chosen = mockChosen[mockRegion];
    if (chosen.length === 0) {
      return null;
    }
    return {
      name: chosen[0],
      region: REGION_NAMES[mockRegion],
      detail: chosen.length === 1 ? '没有备用线路' : '主线路 + ' + (chosen.length - 1) + ' 条备用'
    };
  }

  function syncLine() {
    var line = views.line.line;
    line.testing = null;
    line.recommended = recommendedView();
    line.chooser = chooserView();
    views['line-preparing'].line.recommended = line.recommended;
    views['line-preparing'].line.chooser = line.chooser;
  }

  function applyRegion(code) {
    if (REGION_ORDER.indexOf(code) < 0) {
      return false;
    }
    mockRegion = code;
    mockChosen[code] = defaultChosen(code);
    return true;
  }

  function applyToggle(name) {
    var chosen = mockChosen[mockRegion];
    var index = chosen.indexOf(name);
    if (index >= 0) {
      chosen.splice(index, 1);
      return true;
    }
    var known = mockLines[mockRegion].some(function (line) {
      return line.name === name;
    });
    if (!known || chosen.length >= MAX_LINES) {
      return false;
    }
    chosen.push(name);
    return true;
  }

  function applyMove(name, dir) {
    if (dir !== 'up' && dir !== 'down') {
      return false;
    }
    var chosen = mockChosen[mockRegion];
    var index = chosen.indexOf(name);
    var target = index + (dir === 'up' ? -1 : 1);
    if (index < 0 || target < 0 || target >= chosen.length) {
      return false;
    }
    var moved = chosen[index];
    chosen[index] = chosen[target];
    chosen[target] = moved;
    return true;
  }

  function clearRetestTimer() {
    if (retestTimer) {
      window.clearTimeout(retestTimer);
      retestTimer = 0;
    }
  }

  function hashStep() {
    var name = (window.location.hash || '').replace(/^#/, '');
    return Object.prototype.hasOwnProperty.call(views, name) ? name : 'check';
  }

  function clone(value) {
    return JSON.parse(JSON.stringify(value));
  }

  function pushView() {
    if (!push) {
      return;
    }
    var step = hashStep();
    push({ type: 'wizard', generation: GENERATION, view: clone(views[step]) });
  }

  function replyFailure(message) {
    if (push) {
      push({ type: 'reply', reply: { ok: false, message: message } });
    }
  }

  function showLine() {
    if (hashStep() === 'line') {
      pushView();
    } else {
      window.location.hash = 'line';
    }
  }

  function go(step) {
    if (hashStep() === step) {
      pushView();
    } else {
      window.location.hash = step;
    }
  }

  function clearProtectionTimer() {
    if (protectionTimer) {
      window.clearTimeout(protectionTimer);
      protectionTimer = 0;
    }
  }

  function onHashChange() {
    if (hashStep() !== 'working') {
      clearProtectionTimer();
    }
    if (hashStep() !== 'line-testing') {
      clearRetestTimer();
    }
    pushView();
  }

  function start(pushFn) {
    if (typeof pushFn !== 'function') {
      return;
    }
    push = pushFn;
    syncLine();
    window.addEventListener('hashchange', onHashChange);
    pushView();
  }

  function handle(kind, args) {
    var values = args || {};

    if (kind === 'startSetupCheck') {
      go('line');
      return;
    }

    if (kind === 'wizardBack') {
      var step = hashStep();
      if (step === 'protect') {
        go('line');
      } else if (step === 'line' || step === 'line-testing' || step === 'line-preparing' || step === 'line-failed') {
        go('check');
      } else {
        pushView();
      }
      return;
    }

    if (kind === 'selectLine') {
      go('protect');
      return;
    }

    if (kind === 'selectRegion') {
      if (applyRegion(values.region)) {
        syncLine();
        showLine();
      } else {
        replyFailure('这个地区没有可用线路');
      }
      return;
    }

    if (kind === 'toggleLine') {
      if (applyToggle(values.line)) {
        syncLine();
        showLine();
      } else {
        replyFailure(mockChosen[mockRegion].length >= MAX_LINES ? '最多 5 条' : '这条线路现在不能选');
      }
      return;
    }

    if (kind === 'moveLine') {
      if (applyMove(values.line, values.dir)) {
        syncLine();
        showLine();
      } else {
        replyFailure('这条线路不能移动');
      }
      return;
    }

    if (kind === 'retestLines') {
      clearRetestTimer();
      if (hashStep() === 'line-testing') {
        pushView();
      } else {
        window.location.hash = 'line-testing';
      }
      retestTimer = window.setTimeout(function () {
        retestTimer = 0;
        if (hashStep() === 'line-testing') {
          go('line');
        }
      }, 2000);
      return;
    }

    if (kind === 'startProtection') {
      clearProtectionTimer();
      go('working');
      protectionTimer = window.setTimeout(function () {
        protectionTimer = 0;
        if (hashStep() === 'working') {
          go('login');
        }
      }, 2000);
      return;
    }

    if (kind === 'chooseLineSource') {
      var wanted = values.source;
      var known = views.line.line.sources.some(function (source) {
        return source.id === wanted;
      });
      if (known) {
        views.line.line.selectedSource = wanted;
      }
      if (hashStep() === 'line') {
        pushView();
      } else {
        window.location.hash = 'line';
      }
      return;
    }

    if (push) {
      push({ type: 'reply', reply: { ok: true } });
    }
  }

  window.AegMock = {
    handle: handle,
    start: start
  };
}());
