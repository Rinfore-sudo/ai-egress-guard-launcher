(function () {
  'use strict';

  var STATE_ICONS = {
    protected: 'ti-shield-lock',
    checking: 'ti-loader-2',
    blocked: 'ti-alert-triangle',
    notSetUp: 'ti-settings',
    isolated: 'ti-shield-x'
  };
  var FALLBACK_TITLES = {
    protected: '已受保护',
    checking: '正在检查…',
    blocked: '有问题需要处理',
    notSetUp: '还没有完成设置',
    isolated: '已隔离'
  };
  var ENTRY_ICONS = {
    web: 'ti-world',
    desktop: 'ti-device-desktop',
    code: 'ti-terminal-2'
  };
  var MORE_GROUPS = [
    {
      label: '线路',
      items: [
        { action: 'reselectLine', text: '重新选择线路', icon: 'ti-route' },
        { action: 'rereadVerge', text: '重新从 Clash Verge 读取线路', icon: 'ti-refresh' },
        { action: 'changeLineSource', text: '更换线路来源…', icon: 'ti-arrows-exchange' },
        { action: 'updateSubscription', text: '更新订阅', icon: 'ti-cloud-download' },
        { action: 'switchPinned', text: '切换到下一条备用线路', icon: 'ti-switch-horizontal' }
      ]
    },
    {
      label: '浏览器',
      items: [
        { action: 'openLink', text: '在专用浏览器中打开链接', icon: 'ti-external-link' },
        { action: 'reinstallBrowser', text: '修复专用浏览器', icon: 'ti-download' },
        { action: 'firefoxTerms', text: 'Firefox 欢迎弹窗…', icon: 'ti-message-circle-off' },
        { action: 'openHistory', text: '打开 Claude 访问记录', icon: 'ti-history' },
        { action: 'newHosts', text: 'Claude 新网址…', icon: 'ti-world-search' }
      ]
    },
    {
      label: '诊断',
      items: [
        { action: 'restoreAutoTimeZone', text: '恢复 Windows 自动设置时区', icon: 'ti-clock' },
        { action: 'disableAutoTimeZone', text: '关闭 Windows 自动设置时区', icon: 'ti-clock' },
        { action: 'fixBrowsing', text: '修复浏览器上网…', icon: 'ti-world-cog' },
        { action: 'openLogDir', text: '打开日志目录', icon: 'ti-folder' },
        { action: 'exportLogs', text: '导出排障日志包', icon: 'ti-file-zip' },
        { action: 'firewallSelfTest', text: '防火墙自检', icon: 'ti-shield-check' },
        { action: 'environmentCheck', text: '环境检查', icon: 'ti-list-check' }
      ]
    },
    {
      label: '保护',
      items: [
        { action: 'convertToBuiltin', text: '改用自带内核…', icon: 'ti-cpu' },
        { action: 'cleanVergeRemnant', text: '清理旧 Clash Verge 残留', icon: 'ti-broom' },
        { action: 'resetQuarantine', text: '重置隔离', icon: 'ti-lock-open' },
        { action: 'disarm', text: '撤销全部保护', icon: 'ti-shield-off', danger: true }
      ]
    },
    {
      label: '其他',
      items: [
        { action: 'autoStart', text: '开机自动启动…', icon: 'ti-power' },
        { action: 'exit', text: '退出程序', icon: 'ti-logout' }
      ]
    }
  ];
  var MAX_LOG_LINES = 100;
  var MAX_ACCOUNT_LINES = 5;
  var ALL_LINES_USED_MSG = '所有线路都已被其他账号使用，继续将与其他账号共用出口';
  var ADD_TEST_HINT_MSG = '所选线路都测试通过后才能添加（用来确定这个账号的出口地区）';
  var EDIT_TEST_HINT_MSG = '所选线路都测试通过后才能保存（用来确定这个账号的出口地区）';
  var TOOLS_RESTRICT_NOTE = '只有上面列出的程序能使用开发工具出口，其他程序连接会被拒绝';
  var SWITCH_STEPS = [
    { key: 'gated', label: '断开网络' },
    { key: 'node', label: '切换线路' },
    { key: 'timezone', label: '调整时区' },
    { key: 'rules', label: '更新程序规则' },
    { key: 'launch', label: '打开浏览器' },
    { key: 'verify', label: '核验' }
  ];
  var SWITCH_STEPS_DESKTOP = [
    { key: 'gated', label: '断开网络' },
    { key: 'node', label: '切换线路' },
    { key: 'timezone', label: '调整时区' },
    { key: 'rules', label: '更新程序规则' },
    { key: 'desktop-quiesce', label: '关闭 Claude Desktop' },
    { key: 'desktop-swap', label: '切换 Desktop 工作区' },
    { key: 'launch', label: '打开浏览器' },
    { key: 'verify', label: '核验' },
    { key: 'desktop-launch', label: '打开 Claude Desktop' },
    { key: 'desktop-verify', label: '核验 Desktop' }
  ];
  var ROLLBACK_STEP_LABELS = {
    'rollback-browser': '浏览器',
    'rollback-rules': '程序规则',
    'rollback-timezone': '时区',
    'rollback-node': '线路'
  };
  var ACCOUNT_DOT_TONES = {
    '#f97316': 'tone-0',
    '#ea580c': 'tone-0',
    '#fb923c': 'tone-0',
    '#16794a': 'tone-1',
    '#16a34a': 'tone-1',
    '#10b981': 'tone-1',
    '#8a6100': 'tone-2',
    '#d97706': 'tone-2',
    '#eab308': 'tone-2',
    '#c2410c': 'tone-3',
    '#2563eb': 'tone-3',
    '#3b82f6': 'tone-3',
    '#b42323': 'tone-4',
    '#ef4444': 'tone-4',
    '#7a6656': 'tone-5'
  };

  var el = {};
  var updateLog;
  var codeSessions;
  var codeConfig;
  var codeEnvironment;
  var hostHygiene;
  var state = {
    view: null,
    page: 'home',
    pendingAccountsPage: false,
    busy: null,
    logOpen: false,
    menuOpen: false,
    menuBuilt: false,
    menuReturn: null,
    tzOpen: false,
    tzReturn: null,
    confirmReturn: null,
    confirmMode: null,
    confirmOnOk: null,
    confirmOnCancel: null,
    backendConfirmId: null,
    backendConfirmDone: Object.create(null),
    pending: null,
    toolsSignature: '',
    currentRestrict: false,
    accountMenuId: null,
    accountEdit: null,
    accountAddOpen: false,
    kycOpen: false,
    kycManualOpen: false,
    kycActiveId: null,
    accountsNotice: '',
    pendingSharedAccount: null,
    pendingFormClose: null,
    accountsListSig: '',
    accountsListBaseSig: '',
    standaloneKycSig: '',
    addLinesSig: '',
    addSelectedLines: [],
    addUntestedLines: [],
    addLinePicker: null,
    editInlineRefs: null,
    lineTestPending: null,
    lineTestReplyOverrides: Object.create(null),
    lastErrorSig: '',
    lastErrorDismissed: false,
    wasSwitching: false,
    prepareSwitchId: null,
    prepareSwitchItem: null,
    preserveNoticeOnce: false,
    hostDrafts: Object.create(null),
    hostSubmitting: null,
    newHostsReturn: null,
    usageRange: 'today',
    usageData: null,
    usageTimer: 0,
    usageOpenGroups: {},
    usageMetric: 'all',
    menuFromRail: false
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function make(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function icon(name) {
    var node = document.createElement('i');
    node.className = 'ti ' + name;
    node.setAttribute('aria-hidden', 'true');
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function textOf(value) {
    return typeof value === 'string' ? value : '';
  }

  function shortenPath(path) {
    if (path.length <= 41) {
      return path;
    }
    return path.slice(0, 18) + '\u2026' + path.slice(-22);
  }

  function send(kind, args) {
    if (kind === 'switchAccount' || kind === 'retryAccountRecovery' || kind === 'resyncAccount') {
      state.lastErrorDismissed = true;
      el.accountsLastError.hidden = true;
      setAccountsNotice('');
    }
    if (window.AegBridge && typeof window.AegBridge.send === 'function') {
      return window.AegBridge.send(kind, args || {});
    }
  }

  // The shell (viewport, body, .app) must never scroll; only inner panels do. In the 0.19.15 VM a
  // focus change scrolled the whole UI up ~190px with no way back. Snap it back whenever it moves.
  function pinShell() {
    if (window.scrollX || window.scrollY) window.scrollTo(0, 0);
    [document.documentElement, document.body, document.querySelector('.app')].forEach(function (node) {
      if (node && (node.scrollTop || node.scrollLeft)) { node.scrollTop = 0; node.scrollLeft = 0; }
    });
  }
  window.addEventListener('scroll', pinShell, { passive: true });
  document.addEventListener('scroll', pinShell, { passive: true, capture: true });
  document.addEventListener('focusin', function () { window.requestAnimationFrame(pinShell); });

  function focusIfPossible(node) {
    if (node && document.contains(node) && node.disabled !== true) {
      node.focus();
    }
  }

  function stateKey(value) {
    var name = textOf(value);
    return Object.prototype.hasOwnProperty.call(STATE_ICONS, name) ? name : 'notSetUp';
  }

  /* ---------- 顶部区域 ---------- */

  function renderTimeZonePill(tz) {
    if (!tz) {
      el.tzWrap.hidden = true;
      closeTzPopover(false);
      return;
    }

    var tzState = textOf(tz.state);
    var current = textOf(tz.current);
    var label;
    var toneClass = '';
    if (tz.automatic === true || tzState === 'autoTimeZone') {
      label = '时区 自动（Windows）';
    } else if (tzState === 'matched' || tzState === 'switched') {
      label = '时区 ' + (current || '—');
      toneClass = ' ok';
    } else if (tzState === 'ask') {
      label = '时区待确认';
      toneClass = ' warn';
    } else if (tzState === 'declined' || tzState === 'off') {
      label = '时区 ' + (current || '—');
    } else if (tzState === 'pending') {
      label = '时区 检查后自动对齐';
    } else {
      label = '时区未知';
    }

    el.tzPill.className = 'pill tz-pill' + toneClass;
    el.tzPillText.textContent = label;
    el.tzWrap.hidden = false;
  }

  function renderHero(view) {
    var exit = view.exit && typeof view.exit === 'object' ? view.exit : {};
    var line = textOf(exit.line);
    var region = textOf(exit.region);
    var asn = textOf(exit.asn);
    clear(el.lineSub);
    if (line) {
      var lineText = '固定线路 ' + line;
      if (region || asn) {
        lineText += ' · ' + [region, asn].filter(function (s) { return !!s; }).join(' ');
      }
      el.lineSub.appendChild(document.createTextNode(lineText));
    } else {
      el.lineSub.appendChild(document.createTextNode('还没有选择固定线路'));
    }

    // 启用多账号时，在首页 Hero 展示当前账号色点与名称，点一下直接去账号页切换。
    var accounts = hasAccountsData(view) ? view.accounts : null;
    if (accounts && accounts.enabled && Array.isArray(accounts.items)) {
      var activeAcc = findAccount(accounts.items, textOf(accounts.active));
      if (activeAcc) {
        var chip = make('button', 'hero-account-chip');
        chip.type = 'button';
        chip.title = '当前账号（点此查看或切换账号）';
        chip.appendChild(make('span', 'account-dot ' + accountDotTone(activeAcc.color, activeAcc.id)));
        chip.appendChild(make('span', '', textOf(activeAcc.name) || '当前账号'));
        chip.addEventListener('click', function () {
          setPage('accounts');
        });
        el.lineSub.appendChild(chip);
      }
    }

    var pills = Array.isArray(view.pills) ? view.pills : [];
    while (el.pills.firstChild && el.pills.firstChild !== el.tzWrap) {
      el.pills.removeChild(el.pills.firstChild);
    }

    var count = 0;
    pills.forEach(function (item) {
      if (!item || typeof item !== 'object') {
        return;
      }
      var tone = textOf(item.tone);
      var known = tone === 'ok' || tone === 'warn' || tone === 'bad';
      var pill = make('span', 'pill' + (known ? ' ' + tone : ''));
      pill.appendChild(icon(textOf(item.icon) || 'ti-point'));
      pill.appendChild(make('span', '', textOf(item.text)));
      el.pills.insertBefore(pill, el.tzWrap);
      count += 1;
    });

    var tz = view.timeZone && typeof view.timeZone === 'object' ? view.timeZone : null;
    renderTimeZonePill(tz);
    el.pills.hidden = count === 0 && !tz;
  }

  function syncSharedBanners() {
    var allowShared = state.page === 'home' || state.page === 'accounts';
    if (el.tzBanner) {
      if (!allowShared) {
        el.tzBanner.hidden = true;
      } else if (state.view) {
        var tz = state.view.timeZone && typeof state.view.timeZone === 'object' ? state.view.timeZone : null;
        var st = tz ? textOf(tz.state) : '';
        el.tzBanner.hidden = !(tz && (st === 'ask' || tz.restartDesktop === true));
      }
    }
    if (el.autoTzNotice) {
      if (!allowShared) {
        el.autoTzNotice.hidden = true;
      } else if (state.view) {
        var tz2 = state.view.timeZone && typeof state.view.timeZone === 'object' ? state.view.timeZone : null;
        el.autoTzNotice.hidden = !tz2 || !(tz2.autoDisabledNotice || tz2.autoDisableBlocked);
      }
    }
    if (el.browsingNotice) {
      if (!allowShared) {
        el.browsingNotice.hidden = true;
      } else if (state.view) {
        el.browsingNotice.hidden = !textOf(state.view.browsingHint);
      }
    }
  }

  function renderTimeZone(view) {
    var tz = view.timeZone && typeof view.timeZone === 'object' ? view.timeZone : null;
    if (!el.autoTzNotice) {
      el.autoTzNotice = make('div', 'auto-tz-notice');
      el.autoTzNotice.setAttribute('role', 'status');
      el.autoTzNoticeText = make('span', '');
      el.autoTzNotice.appendChild(el.autoTzNoticeText);
      var dismiss = make('button', 'btn subtle', '关闭');
      dismiss.type = 'button';
      dismiss.addEventListener('click', function () { send('dismissAutoTimeZoneNotice'); });
      el.autoTzNotice.appendChild(dismiss);
      el.tzBanner.parentNode.insertBefore(el.autoTzNotice, el.tzBanner);
    }
    el.autoTzNotice.hidden = !tz || !(tz.autoDisabledNotice || tz.autoDisableBlocked);
    el.autoTzNotice.lastChild.hidden = !tz || !tz.autoDisabledNotice;
    if (tz && tz.autoDisableBlocked) {
      el.autoTzNoticeText.textContent = 'Windows 自动设置时区开着，电脑时区没有改。可以在更多菜单里关掉';
    } else if (tz && tz.autoDisabledNotice) {
      // Name the city only once the switch has happened; at startup the clock is still on the
      // zone exit restored (0.19.24 VM read "改为 北京" while about to switch to Taipei).
      var tzSettled = textOf(tz.state) === 'switched' || textOf(tz.state) === 'matched';
      el.autoTzNoticeText.textContent = tzSettled
        ? '已关闭 Windows 自动设置时区，电脑时区改为 ' + textOf(tz.current) + '。卸载或恢复网络时会恢复'
        : '已关闭 Windows 自动设置时区，电脑时区会跟随出口。卸载或恢复网络时会恢复';
    }
    if (!tz) {
      el.tzMode.checked = true;
      el.tzBanner.hidden = true;
      el.tzBannerActions.hidden = true;
      return;
    }

    el.tzMode.checked = textOf(tz.mode) !== 'off';
    el.tzMode.disabled = !!state.busy;
    var description = el.tzWrap.querySelector('.tz-popover-desc');
    if (description) description.textContent = 'Claude 会读取电脑时区。出口和本机时差相同时，会自动把电脑时区换成出口所在地，时钟不变；时差不同时会先问你。'
      + (tz.autoTimeZoneOriginal ? 'Windows 自动设置时区会在卸载、恢复网络或手动恢复时重新开启。' : '退出时自动改回。')
      + '专用浏览器的语言偏好也会跟着出口地区调整（下次打开浏览器时生效）。';

    var tzState = textOf(tz.state);
    if (tzState === 'ask') {
      var current = textOf(tz.current) || '本机';
      var target = textOf(tz.target) || '出口';
      el.tzBannerIcon.className = 'ti ti-clock';
      el.tzBannerText.textContent = tz.clockChanges !== false
        ? '电脑时区（' + current + '）和出口（' + target + '）不一致。改成出口时区后，电脑右下角的时钟也会变成' + target + '时间。'
        : '电脑时区（' + current + '）和出口（' + target + '）不一致。';
      el.tzAccept.textContent = '改成' + target + '时间';
      el.tzAccept.disabled = !!state.busy;
      el.tzDecline.disabled = !!state.busy;
      el.tzBannerActions.hidden = false;
      el.tzBanner.hidden = false;
      return;
    }

    if (tz.restartDesktop === true) {
      el.tzBannerIcon.className = 'ti ti-info-circle';
      el.tzBannerText.textContent = '已切换时区，重启 Claude Desktop 后生效。';
      el.tzBannerActions.hidden = true;
      el.tzBanner.hidden = false;
      return;
    }

    el.tzBanner.hidden = true;
    el.tzBannerActions.hidden = true;
  }

  /* ---------- 修复浏览器上网提示（W48） ---------- */

  function renderBrowsingHint(view) {
    var text = textOf(view && view.browsingHint);
    if (!el.browsingNotice) {
      el.browsingNotice = make('div', 'auto-tz-notice');
      el.browsingNotice.setAttribute('role', 'status');
      el.browsingNoticeText = make('span', '');
      el.browsingNotice.appendChild(el.browsingNoticeText);
      var fix = make('button', 'btn small', '修复');
      fix.type = 'button';
      fix.addEventListener('click', function () { send('menu', { action: 'fixBrowsing' }); });
      el.browsingNotice.appendChild(fix);
      var dismiss = make('button', 'btn subtle', '不再提示');
      dismiss.type = 'button';
      dismiss.addEventListener('click', function () {
        el.browsingNotice.hidden = true;
        send('menu', { action: 'dismissBrowsingHint' });
      });
      el.browsingNotice.appendChild(dismiss);
      el.tzBanner.parentNode.insertBefore(el.browsingNotice, el.tzBanner);
    }
    el.browsingNoticeText.textContent = text;
    el.browsingNotice.hidden = !text;
  }

  /* ---------- 状态横幅 ---------- */

  function renderStatus(view) {
    var key = stateKey(view.state);
    el.status.className = 'status state-' + key.toLowerCase();
    el.status.setAttribute('aria-busy', state.busy ? 'true' : 'false');

    clear(el.statusIcon);
    el.statusIcon.appendChild(icon(STATE_ICONS[key] + (key === 'checking' ? ' spin' : '')));

    el.statusTitle.textContent = textOf(view.title) || FALLBACK_TITLES[key];
    el.statusDetail.textContent = textOf(view.detail);

    var monitor = view.monitor && typeof view.monitor === 'object' ? view.monitor : {};
    var enabled = monitor.enabled === true;
    el.monitor.checked = enabled;
    el.monitorText.textContent = textOf(monitor.text)
      || (enabled ? '持续检查已开' : '持续检查未开');
    el.monitor.disabled = !!state.busy;
    el.disconnect.disabled = !!state.busy;
  }

  /* ---------- Desktop 更新 ---------- */

  function renderDesktopUpdate(view) {
    var du = view.desktopUpdate && typeof view.desktopUpdate === 'object' ? view.desktopUpdate : null;
    if (!du) {
      el.desktopUpdateCard.hidden = true;
      return;
    }

    var duState = textOf(du.state);
    var msg = textOf(du.message) || 'Claude Desktop 已更新到新版本，需要授权一次才能继续受保护';
    var detail = textOf(du.detail);
    var busy = !!state.busy;

    el.desktopUpdateCard.hidden = false;
    el.desktopUpdateMsg.textContent = msg;

    clear(el.desktopUpdateBtn);
    if (duState === 'working') {
      el.desktopUpdateDetail.hidden = true;
      el.desktopUpdateDetail.textContent = '';
      el.desktopUpdateHint.hidden = true;
      el.desktopUpdateBtn.appendChild(icon('ti-loader-2 spin'));
      el.desktopUpdateBtn.appendChild(document.createTextNode('正在授权…'));
      el.desktopUpdateBtn.disabled = true;
    } else if (duState === 'failed') {
      el.desktopUpdateDetail.textContent = detail || '授权没有完成，请重试';
      el.desktopUpdateDetail.hidden = false;
      el.desktopUpdateHint.hidden = true;
      el.desktopUpdateBtn.textContent = '重试';
      el.desktopUpdateBtn.disabled = busy;
    } else {
      el.desktopUpdateDetail.hidden = true;
      el.desktopUpdateDetail.textContent = '';
      el.desktopUpdateHint.hidden = false;
      el.desktopUpdateBtn.textContent = '授权并继续';
      el.desktopUpdateBtn.disabled = busy;
    }
  }

  /* ---------- 入口卡片 ---------- */

  function renderEntries(view) {
    var entries = Array.isArray(view.entries) ? view.entries : [];
    clear(el.entries);
    entries.forEach(function (entry) {
      if (!entry || typeof entry !== 'object') {
        return;
      }
      var id = textOf(entry.id);
      var ready = entry.ready === true;
      var detail = ready ? textOf(entry.detail) : (textOf(entry.reason) || '现在不可用');

      var card = make('button', 'entry-card' + (ready && id === 'web' ? ' featured' : ''));
      card.type = 'button';
      card.disabled = !ready || !!state.busy;
      card.setAttribute('data-entry', id);
      if (!ready) {
        card.title = detail;
      }

      var iconBox = make('span', 'entry-icon');
      iconBox.appendChild(icon(ENTRY_ICONS[id] || 'ti-world'));
      card.appendChild(iconBox);

      card.appendChild(make('h3', '', textOf(entry.title) || id));
      var note = make('p', ready ? '' : 'need');
      if (!ready) {
        note.appendChild(icon('ti-alert-triangle'));
      }
      note.appendChild(document.createTextNode(detail));
      card.appendChild(note);

      if (ready) {
        card.appendChild(icon('ti-arrow-up-right entry-go'));
        card.addEventListener('click', function () {
          send('launch', { target: id });
        });
      }

      el.entries.appendChild(card);
    });
  }

  /* ---------- 问题区 ---------- */

  function renderIssues(view) {
    var issues = Array.isArray(view.issues) ? view.issues : [];
    clear(el.issueList);

    if (issues.length === 0 && view.canRepair !== true) {
      el.issues.hidden = true;
      el.repair.disabled = true;
      return;
    }

    el.issues.hidden = false;
    issues.forEach(function (issue) {
      if (!issue || typeof issue !== 'object') {
        return;
      }
      var severity = textOf(issue.severity);
      var row = make('li', 'issue-item');
      var iconBox = make('span', 'issue-ic');
      iconBox.appendChild(icon(severity === 'fail' ? 'ti-alert-triangle' : 'ti-info-circle'));
      row.appendChild(iconBox);

      var body = make('div', '');
      body.appendChild(make('p', 't', textOf(issue.title)));
      body.appendChild(make('p', 'd', textOf(issue.detail)));
      if (textOf(issue.id) === 'verge-remnant') {
        var cleanBtn = make('button', 'btn small', '立即清理旧残留');
        cleanBtn.type = 'button';
        cleanBtn.disabled = !!state.busy;
        cleanBtn.addEventListener('click', function () {
          send('menu', { action: 'cleanVergeRemnant' });
        });
        body.appendChild(cleanBtn);
      }
      row.appendChild(body);
      el.issueList.appendChild(row);
    });

    el.repair.disabled = view.canRepair !== true || !!state.busy;
    el.repair.title = view.canRepair === true ? '' : '当前不能自动修复';
  }

  /* ---------- 开发工具出口 ---------- */

  function renderProgramList(programs, max, busy) {
    var scrollTop = el.toolsPrograms.scrollTop;
    clear(el.toolsPrograms);

    if (programs.length === 0) {
      el.toolsPrograms.appendChild(make('li', 'program-empty', '还没有添加程序'));
    }

    programs.forEach(function (program) {
      if (!program || typeof program !== 'object') {
        return;
      }
      var path = textOf(program.path);
      if (!path) {
        return;
      }
      var name = textOf(program.name) || path;
      var exists = program.exists !== false;

      var row = make('li', 'program');

      var iconBox = make('span', 'program-icon');
      iconBox.appendChild(icon('ti-app-window'));
      row.appendChild(iconBox);

      var body = make('div', 'program-body');
      body.appendChild(make('span', 'program-name', name));
      var pathText = make('span', 'program-path', shortenPath(path));
      pathText.title = path;
      body.appendChild(pathText);
      if (!exists) {
        body.appendChild(make('span', 'program-missing', '找不到这个程序'));
      } else if (program.traffic === 'recent') {
        body.appendChild(make('span', 'program-traffic is-recent', '最近有流量'));
      } else if (program.traffic === 'none') {
        body.appendChild(make('span', 'program-traffic', '还没看到流量'));
      }
      row.appendChild(body);

      var actions = make('div', 'program-actions');

      var open = make('button', 'btn small', '打开');
      open.type = 'button';
      open.disabled = busy || !exists;
      if (!exists) {
        open.title = '找不到这个程序';
      }
      open.addEventListener('click', function () {
        if (!state.busy && exists) {
          send('launchToolProgram', { path: path });
        }
      });
      actions.appendChild(open);

      var remove = make('button', 'icon-btn');
      remove.type = 'button';
      remove.title = '移除';
      remove.setAttribute('aria-label', '移除 ' + name);
      remove.appendChild(icon('ti-trash'));
      remove.disabled = busy;
      remove.addEventListener('click', function () {
        if (state.busy || state.confirmMode === 'backend') {
          return;
        }
        openConfirm({
          title: '从列表里移除 ' + name + '？',
          text: path,
          okText: '移除',
          command: { kind: 'removeToolProgram', args: { path: path } }
        });
      });
      actions.appendChild(remove);

      row.appendChild(actions);
      el.toolsPrograms.appendChild(row);
    });

    var full = programs.length >= max;
    el.addProgram.disabled = busy || full;
    el.addProgram.title = full ? '最多添加 ' + max + ' 个程序' : '';
    el.toolsPrograms.scrollTop = scrollTop;
  }

  function renderTools(view) {
    var tools = view.tools && typeof view.tools === 'object' ? view.tools : {};
    var options = Array.isArray(tools.options) ? tools.options : [];
    var programs = Array.isArray(tools.programs) ? tools.programs : [];
    var max = typeof tools.max === 'number' && tools.max > 0 ? tools.max : 20;
    var restrictAvailable = tools.restrictAvailable === true;
    var restrict = tools.restrict === true && restrictAvailable;
    var busy = !!state.busy;
    var selected = textOf(tools.selected);
    var signature = options.map(function (option) {
      return option && typeof option === 'object'
        ? textOf(option.id) + '\u0001' + textOf(option.name)
        : '';
    }).join('\u0002') + '\u0003' + selected;

    if (signature !== state.toolsSignature) {
      state.toolsSignature = signature;
      clear(el.toolsExit);
      options.forEach(function (option) {
        if (!option || typeof option !== 'object') {
          return;
        }
        var id = textOf(option.id);
        if (!id) {
          return;
        }
        var item = document.createElement('option');
        item.value = id;
        item.textContent = textOf(option.name) || id;
        if (id === selected) {
          item.selected = true;
        }
        el.toolsExit.appendChild(item);
      });
    }

    el.toolsNote.textContent = restrict ? TOOLS_RESTRICT_NOTE : textOf(tools.note);
    el.toolsExit.disabled = busy || options.length === 0;
    el.testTools.disabled = busy || options.length === 0;

    // W46: in Verge mode the switch needs the bundled core; say so and offer the way there.
    var needsBuiltin = tools.restrictNeedsBuiltin === true;
    state.currentRestrict = restrict;
    el.toolsRestrict.checked = restrict;
    el.toolsRestrict.disabled = busy || !restrictAvailable;
    el.toolsRestrict.title = restrictAvailable ? '' : (needsBuiltin ? '这个开关需要自带内核' : '先添加程序');
    el.toolsRestrictHint.textContent = needsBuiltin ? '这个开关需要自带内核' : '先添加程序';
    el.toolsRestrictHint.hidden = restrictAvailable;
    el.toolsConvert.hidden = !needsBuiltin;
    el.toolsConvert.disabled = busy;

    var port = typeof tools.port === 'number' && tools.port > 0 ? tools.port : 0;
    state.toolsProxy = port ? 'http://127.0.0.1:' + port : '';
    el.toolsProxyText.textContent = port ? '复制代理地址（' + state.toolsProxy + '）' : '复制代理地址';
    el.copyToolsProxy.disabled = busy || !port;
    el.openToolsTerminal.disabled = busy || !port;

    renderProgramList(programs, max, busy);
  }

  /* ---------- 添加程序对话框（W46） ---------- */

  function openToolPicker() {
    state.toolPickerReturn = document.activeElement;
    state.toolPickerOpen = true;
    el.toolPickerSearch.value = '';
    el.toolPicker.hidden = false;
    renderToolPicker(state.view);
    el.toolPickerSearch.focus();
    send('listToolCandidates', {});
  }

  function closeToolPicker(restoreFocus) {
    if (el.toolPicker.hidden) {
      return;
    }
    state.toolPickerOpen = false;
    el.toolPicker.hidden = true;
    if (restoreFocus !== false && state.toolPickerReturn) {
      focusIfPossible(state.toolPickerReturn);
    }
  }

  function renderToolPicker(view) {
    if (!state.toolPickerOpen || !el.toolPicker || el.toolPicker.hidden) {
      return;
    }
    var tools = view && view.tools && typeof view.tools === 'object' ? view.tools : {};
    var picker = tools.picker && typeof tools.picker === 'object' ? tools.picker : null;
    var pickerState = picker ? textOf(picker.state) : 'loading';
    var items = picker && Array.isArray(picker.items) ? picker.items : [];
    var listId = picker ? textOf(picker.id) : '';
    var query = el.toolPickerSearch.value.trim().toLowerCase();
    var signature = pickerState + '\u0001' + listId + '\u0001' + query + '\u0001' + items.map(function (item) {
      return item && typeof item === 'object' ? textOf(item.index) + (item.added === true ? '+' : '-') : '';
    }).join(',') + '\u0001' + (state.busy ? 'b' : '');
    if (signature === state.toolPickerSignature) {
      return;
    }
    state.toolPickerSignature = signature;
    el.toolPickerBrowse.disabled = !!state.busy;
    clear(el.toolPickerList);

    if (pickerState === 'loading') {
      el.toolPickerStatus.textContent = '正在查找电脑上的程序…';
      return;
    }
    if (pickerState === 'failed') {
      el.toolPickerStatus.textContent = '没能列出电脑上的程序，可以点「浏览…」自己选。';
      return;
    }

    var shown = items.filter(function (item) {
      if (!item || typeof item !== 'object') {
        return false;
      }
      if (!query) {
        return true;
      }
      return textOf(item.name).toLowerCase().indexOf(query) >= 0 || textOf(item.path).toLowerCase().indexOf(query) >= 0;
    });
    el.toolPickerStatus.textContent = shown.length === 0
      ? (query ? '没有找到匹配的程序。' : '没有找到可添加的程序，可以点「浏览…」自己选。')
      : '点「添加」把程序放进开发工具列表。找不到的话，可以点「浏览…」。';

    var lastGroup = '';
    shown.forEach(function (item) {
      var group = textOf(item.group);
      if (group !== lastGroup) {
        lastGroup = group;
        el.toolPickerList.appendChild(make('p', 'tool-picker-group', group === 'known' ? '常用开发工具' : '电脑上的其他程序'));
      }
      var row = make('div', 'tool-picker-item');
      var iconBox = make('span', 'program-icon');
      iconBox.appendChild(icon(group === 'known' ? 'ti-code' : 'ti-app-window'));
      row.appendChild(iconBox);
      var body = make('div', 'tool-picker-body');
      body.appendChild(make('span', 'tool-picker-name', textOf(item.name)));
      var pathText = make('span', 'tool-picker-path', textOf(item.path));
      pathText.title = textOf(item.path);
      body.appendChild(pathText);
      row.appendChild(body);
      if (item.added === true) {
        row.appendChild(make('span', 'tool-picker-added', '已添加'));
      } else {
        var add = make('button', 'btn small', '添加');
        add.type = 'button';
        add.disabled = !!state.busy;
        add.addEventListener('click', function () {
          if (!state.busy) {
            send('addToolCandidate', { list: listId, index: String(item.index) });
          }
        });
        row.appendChild(add);
      }
      el.toolPickerList.appendChild(row);
    });
  }

  /* ---------- 更换线路来源（W47） ---------- */

  // The backend keeps the list; the page only sends back an item's id ("verge", "app-<list>-<n>",
  // "subscription" or "file"). Links and file choices are asked for in native windows.
  function openLineSourcePicker() {
    state.lineSourceReturn = document.activeElement;
    state.lineSourceOpen = true;
    state.lineSourceSignature = '';
    el.lineSourcePicker.hidden = false;
    renderLineSourcePicker(state.view);
    el.lineSourceClose.focus();
  }

  function closeLineSourcePicker(restoreFocus) {
    if (el.lineSourcePicker.hidden) {
      return;
    }
    state.lineSourceOpen = false;
    el.lineSourcePicker.hidden = true;
    if (restoreFocus !== false && state.lineSourceReturn) {
      focusIfPossible(state.lineSourceReturn);
    }
  }

  function lineSourceRow(id, iconName, title, detail, badge, available) {
    var row = make('div', 'tool-picker-item');
    var iconBox = make('span', 'program-icon');
    iconBox.appendChild(icon(iconName));
    row.appendChild(iconBox);
    var body = make('div', 'tool-picker-body');
    body.appendChild(make('span', 'tool-picker-name', title));
    body.appendChild(make('span', 'tool-picker-path', detail));
    row.appendChild(body);
    if (badge) {
      row.appendChild(make('span', 'tool-picker-added', badge));
    }
    var use = make('button', 'btn small', '用这个');
    use.type = 'button';
    use.disabled = !!state.busy || !available;
    use.addEventListener('click', function () {
      if (!state.busy) {
        closeLineSourcePicker(true);
        send('chooseLineSource', { source: id });
      }
    });
    row.appendChild(use);
    return row;
  }

  function renderLineSourcePicker(view) {
    if (!state.lineSourceOpen || !el.lineSourcePicker || el.lineSourcePicker.hidden) {
      return;
    }
    var data = view && view.lineSources && typeof view.lineSources === 'object' ? view.lineSources : {};
    var pickerState = textOf(data.picker) || 'loading';
    var items = Array.isArray(data.items) ? data.items : [];
    var signature = pickerState + '\u0001' + items.map(function (item) {
      return item && typeof item === 'object' ? textOf(item.id) + textOf(item.detail) + (item.available === false ? '-' : '+') : '';
    }).join(',') + '\u0001' + (state.busy ? 'b' : '');
    if (signature === state.lineSourceSignature) {
      return;
    }
    state.lineSourceSignature = signature;
    clear(el.lineSourceList);
    if (pickerState === 'loading') {
      el.lineSourceStatus.textContent = '正在查找电脑上的代理软件…';
    } else if (pickerState === 'failed') {
      el.lineSourceStatus.textContent = '没能查找电脑上的代理软件，可以粘贴订阅链接或选择配置文件。';
    } else {
      el.lineSourceStatus.textContent = items.length === 0
        ? '电脑上没有找到能读取线路的代理软件，可以粘贴订阅链接或选择配置文件。'
        : '选一个地方读取线路。换了以后，原来的固定线路如果不在新线路里，会请你重新选择。';
    }
    if (pickerState === 'ready' && items.length > 0) {
      el.lineSourceList.appendChild(make('p', 'tool-picker-group', '电脑上的代理软件'));
      items.forEach(function (item) {
        if (item && typeof item === 'object') {
          el.lineSourceList.appendChild(lineSourceRow(textOf(item.id), 'ti-download', textOf(item.title), textOf(item.detail),
            textOf(item.badge), item.available !== false));
        }
      });
    }
    el.lineSourceList.appendChild(make('p', 'tool-picker-group', '其他方式'));
    el.lineSourceList.appendChild(lineSourceRow('subscription', 'ti-link', '粘贴订阅链接', '机场后台里的订阅地址，确认后马上下载', '', true));
    el.lineSourceList.appendChild(lineSourceRow('file', 'ti-file-import', '选择配置文件', '.yaml 格式的配置文件', '', true));
  }

  /* ---------- 多账号 ---------- */

  function hasAccountsData(view) {
    return !!(view && view.accounts && typeof view.accounts === 'object');
  }

  function hasKycData(view) {
    return !!(view && view.kyc && typeof view.kyc === 'object');
  }

  function stopUsagePolling() {
    if (state.usageTimer) {
      window.clearInterval(state.usageTimer);
      state.usageTimer = 0;
    }
  }

  function startUsagePolling() {
    stopUsagePolling();
    send('getUsage', { range: state.usageRange });
    state.usageTimer = window.setInterval(function () {
      if (state.page === 'usage') {
        send('getUsage', { range: state.usageRange });
      }
    }, 15000);
  }

  function normalizeUsageRange(range) {
    if (range === '30d') {
      return '30d';
    }
    if (range === '7d') {
      return '7d';
    }
    return 'today';
  }

  function syncUsageRangeButtons() {
    var active = normalizeUsageRange(state.usageRange);
    var pairs = [
      [el.usageRangeToday, active === 'today'],
      [el.usageRange7d, active === '7d'],
      [el.usageRange30d, active === '30d']
    ];
    pairs.forEach(function (pair) {
      if (pair[0]) {
        pair[0].classList.toggle('is-active', pair[1]);
        pair[0].setAttribute('aria-pressed', pair[1] ? 'true' : 'false');
      }
    });
  }

  function setUsageRange(nextRange) {
    state.usageRange = normalizeUsageRange(nextRange);
    syncUsageRangeButtons();
    if (state.page === 'usage') {
      startUsagePolling();
    } else {
      send('getUsage', { range: state.usageRange });
    }
  }

  function setPage(page) {
    var next = 'home';
    if (page === 'about') {
      next = 'about';
    } else if (page === 'usage') {
      next = 'usage';
    } else if (page === 'settings') {
      next = 'settings';
    } else if (page === 'accounts' && hasAccountsData(state.view)) {
      next = 'accounts';
    }
    state.page = next;
    el.homeView.hidden = next !== 'home';
    el.accountsView.hidden = next !== 'accounts';
    if (el.usageView) {
      el.usageView.hidden = next !== 'usage';
    }
    if (codeSessions) codeSessions.setActive(next === 'usage');
    if (el.settingsView) {
      el.settingsView.hidden = next !== 'settings';
    }
    if (codeConfig) codeConfig.setActive(next === 'settings');
    if (codeEnvironment) codeEnvironment.setActive(next === 'settings');
    if (hostHygiene) hostHygiene.setActive(next === 'settings');
    el.aboutView.hidden = next !== 'about';

    el.navHome.classList.toggle('on', next === 'home');
    el.navAccounts.classList.toggle('on', next === 'accounts');
    if (el.navUsage) {
      el.navUsage.classList.toggle('on', next === 'usage');
    }
    if (el.navSettings) {
      el.navSettings.classList.toggle('on', next === 'settings');
    }
    el.navAbout.classList.toggle('on', next === 'about');
    var navPairs = [
      [el.navHome, next === 'home'],
      [el.navAccounts, next === 'accounts'],
      [el.navAbout, next === 'about']
    ];
    if (el.navUsage) {
      navPairs.push([el.navUsage, next === 'usage']);
    }
    if (el.navSettings) {
      navPairs.push([el.navSettings, next === 'settings']);
    }
    navPairs.forEach(function (pair) {
      if (pair[1]) {
        pair[0].setAttribute('aria-current', 'page');
      } else {
        pair[0].removeAttribute('aria-current');
      }
    });
    el.scroll.scrollTop = 0;
    syncSharedBanners();

    if (next === 'usage') {
      syncUsageRangeButtons();
      if (!state.usageData) {
        renderUsage(null);
      }
      startUsagePolling();
    } else {
      stopUsagePolling();
    }
  }

  function syncPageFromHash() {
    var hash = (window.location.hash || '').replace(/^#/, '');
    if (hash === 'about') {
      state.pendingAccountsPage = false;
      setPage('about');
      return;
    }
    if (hash === 'settings') {
      state.pendingAccountsPage = false;
      setPage('settings');
      return;
    }
    if (hash === 'usage' || hash === 'usage-empty') {
      state.pendingAccountsPage = false;
      setPage('usage');
      return;
    }
    if (hash === 'accounts'
        || hash.indexOf('accounts-') === 0
        || hash.indexOf('desktop-swap-') === 0
        || hash.indexOf('switch-') === 0
        || hash.indexOf('kyc-') === 0
        || hash.indexOf('login-') === 0
        || hash.indexOf('identity-') === 0) {
      if (hasAccountsData(state.view)) {
        setPage('accounts');
        state.pendingAccountsPage = false;
      } else {
        state.pendingAccountsPage = true;
      }
      return;
    }
    state.pendingAccountsPage = false;
    if (hash) {
      setPage('home');
    }
  }

  function validateAccountName(raw) {
    var name = typeof raw === 'string' ? raw.trim() : '';
    if (!name || name.length > 20 || /[\u0000-\u001f\u007f-\u009f]/.test(name)) {
      return null;
    }
    return name;
  }

  function normalizeBackups(raw) {
    var text = typeof raw === 'string' ? raw : '';
    return text.replace(/，/g, ',').split(',').map(function (part) {
      return part.trim();
    }).filter(function (part) {
      return !!part;
    });
  }

  function normalizeLineTest(rawTest) {
    if (!rawTest || typeof rawTest !== 'object') {
      return null;
    }
    var latency = typeof rawTest.latencyMs === 'number' && isFinite(rawTest.latencyMs)
      ? Math.round(rawTest.latencyMs)
      : null;
    return {
      ok: rawTest.ok === true,
      latencyMs: latency,
      country: textOf(rawTest.country).trim() || null,
      countryName: textOf(rawTest.countryName).trim() || null,
      asn: textOf(rawTest.asn).trim() || null,
      org: textOf(rawTest.org).trim() || null,
      at: textOf(rawTest.at).trim() || null,
      error: textOf(rawTest.error).trim() || null
    };
  }

  function normalizeAccountLines(rawLines) {
    if (!Array.isArray(rawLines)) {
      return null;
    }
    var list = [];
    rawLines.forEach(function (item) {
      if (!item || typeof item !== 'object') {
        return;
      }
      var name = textOf(item.name).trim();
      if (!name) {
        return;
      }
      var region = textOf(item.region).trim();
      var regionCode = textOf(item.regionCode).trim().toUpperCase();
      var usedBy = Array.isArray(item.usedBy) ? item.usedBy.map(function (u) {
        return textOf(u).trim();
      }).filter(function (u) {
        return !!u;
      }) : [];
      var overrideTest = Object.prototype.hasOwnProperty.call(state.lineTestReplyOverrides, name)
        ? state.lineTestReplyOverrides[name]
        : null;
      var test = overrideTest || normalizeLineTest(item.test);
      list.push({
        name: name,
        region: region || (test && test.countryName) || null,
        regionCode: regionCode || (test && test.country ? test.country.toUpperCase() : null) || null,
        usedBy: usedBy,
        test: test
      });
    });
    return list;
  }

  function findLineNamed(lines, name) {
    var target = textOf(name).trim();
    if (!target || !Array.isArray(lines)) {
      return null;
    }
    var i;
    for (i = 0; i < lines.length; i += 1) {
      if (lines[i] && lines[i].name === target) {
        return lines[i];
      }
    }
    return null;
  }

  function hasLineNamed(lines, name) {
    return !!findLineNamed(lines, name);
  }

  function areAllLinesUsed(lines) {
    return Array.isArray(lines) && lines.length > 0 && lines.every(function (line) {
      return line.usedBy.length > 0;
    });
  }

  function normalizeSelectedOrder(rawList, validLines, maxCount) {
    var limit = maxCount > 0 ? maxCount : MAX_ACCOUNT_LINES;
    var list = Array.isArray(rawList) ? rawList : [];
    var seen = Object.create(null);
    var out = [];
    list.forEach(function (item) {
      var name = textOf(item).trim();
      if (!name || seen[name]) {
        return;
      }
      if (Array.isArray(validLines) && !hasLineNamed(validLines, name)) {
        return;
      }
      seen[name] = true;
      if (out.length < limit) {
        out.push(name);
      }
    });
    return out;
  }

  function extractItemLines(item) {
    if (!item || typeof item !== 'object') {
      return [];
    }
    var list = [];
    if (Array.isArray(item.lines) && item.lines.length > 0) {
      list = item.lines;
    } else {
      if (textOf(item.line).trim()) {
        list.push(item.line);
      }
      if (Array.isArray(item.backups)) {
        list = list.concat(item.backups);
      }
    }
    return normalizeSelectedOrder(list, null, MAX_ACCOUNT_LINES);
  }

  function areSelectedLinesTestedOk(lines, order, untested) {
    if (!Array.isArray(order) || order.length === 0) {
      return false;
    }
    var untestedList = Array.isArray(untested) ? untested : [];
    return order.every(function (name) {
      if (untestedList.indexOf(name) >= 0) {
        return false;
      }
      var lineObj = findLineNamed(lines, name);
      return !!(lineObj && lineObj.test && lineObj.test.ok === true);
    });
  }

  function buildExitSummaryText(lines, order) {
    if (!Array.isArray(order) || order.length === 0) {
      return '';
    }
    var seen = Object.create(null);
    var parts = [];
    order.forEach(function (name) {
      var lineObj = findLineNamed(lines, name);
      if (!lineObj || !lineObj.test || lineObj.test.ok !== true) {
        return;
      }
      var country = textOf(lineObj.test.countryName).trim()
        || textOf(lineObj.test.country).trim()
        || textOf(lineObj.region).trim();
      var org = textOf(lineObj.test.org).trim() || textOf(lineObj.test.asn).trim();
      var itemText = [country, org].filter(Boolean).join(' · ');
      if (itemText && !seen[itemText]) {
        seen[itemText] = true;
        parts.push(itemText);
      }
    });
    return parts.join('、');
  }

  function compareByName(a, b) {
    if (a.name < b.name) {
      return -1;
    }
    if (a.name > b.name) {
      return 1;
    }
    return 0;
  }

  function groupAccountLines(lines, query) {
    var q = textOf(query).trim().toLowerCase();
    var groupsMap = Object.create(null);
    var groups = [];

    (Array.isArray(lines) ? lines : []).forEach(function (line) {
      if (q && line.name.toLowerCase().indexOf(q) < 0) {
        return;
      }
      var code = textOf(line.regionCode).trim().toUpperCase();
      var region = textOf(line.region).trim();
      var isUnknown = !code && !region;
      var key = code ? ('C:' + code) : (region ? ('R:' + region) : '__OTHER__');
      var title = region || code || '其他';
      if (isUnknown) {
        title = '其他';
      }
      if (!Object.prototype.hasOwnProperty.call(groupsMap, key)) {
        var group = {
          key: key,
          title: title,
          sortKey: isUnknown ? '\uffff' : (code || region),
          isUnknown: isUnknown,
          items: []
        };
        groupsMap[key] = group;
        groups.push(group);
      }
      groupsMap[key].items.push(line);
    });

    groups.sort(function (a, b) {
      if (a.isUnknown !== b.isUnknown) {
        return a.isUnknown ? 1 : -1;
      }
      if (a.sortKey < b.sortKey) {
        return -1;
      }
      if (a.sortKey > b.sortKey) {
        return 1;
      }
      return 0;
    });

    groups.forEach(function (group) {
      group.items.sort(compareByName);
    });
    return groups;
  }

  function formatLineTestSuccess(test, line) {
    var parts = [];
    if (typeof test.latencyMs === 'number' && isFinite(test.latencyMs)) {
      parts.push(Math.round(test.latencyMs) + 'ms');
    }
    var country = test.countryName || test.country || (line && line.region) || '';
    if (country) {
      parts.push(country);
    }
    var org = test.org || test.asn || '';
    if (org) {
      parts.push(org);
    }
    return parts.length > 0 ? parts.join(' · ') : '可用';
  }

  function formatLineTestFailure(test) {
    return (test && test.error) ? test.error : '不通';
  }

  function createLinePicker(config) {
    var maxLines = config.max > 0 ? config.max : MAX_ACCOUNT_LINES;
    var root = make('div', 'line-picker');

    var searchWrap = make('div', 'line-picker-search-wrap');
    searchWrap.appendChild(icon('ti-search'));
    var searchInput = make('input', 'input line-picker-search');
    searchInput.type = 'text';
    if (config.searchId) {
      searchInput.id = config.searchId;
    }
    searchInput.placeholder = config.searchPlaceholder || '搜索线路名称';
    searchInput.setAttribute('aria-label', config.searchAriaLabel || '搜索线路');
    searchWrap.appendChild(searchInput);
    root.appendChild(searchWrap);

    var listEl = make('div', 'line-picker-list');
    listEl.setAttribute('role', 'group');
    listEl.setAttribute('aria-label', config.listAriaLabel || '选择线路（最多 ' + maxLines + ' 条）');
    root.appendChild(listEl);

    var picksBox = make('div', 'line-picker-picks');
    var picksHead = make('div', 'line-picker-picks-head');
    picksHead.appendChild(make('span', 'line-picker-picks-title', '已选顺序'));
    var picksCountEl = make('span', 'line-picker-picks-count', '0/' + maxLines);
    picksHead.appendChild(picksCountEl);
    picksBox.appendChild(picksHead);

    var picksListEl = make('div', 'line-picker-picks-list');
    picksListEl.setAttribute('role', 'list');
    picksListEl.setAttribute('aria-label', '已选线路顺序');
    picksBox.appendChild(picksListEl);
    root.appendChild(picksBox);

    var exitSummaryEl = make('p', 'line-picker-exit-summary');
    exitSummaryEl.hidden = true;
    root.appendChild(exitSummaryEl);

    var testBar = make('div', 'line-picker-testbar');
    var testBtn = make('button', 'btn small line-test-btn');
    testBtn.type = 'button';
    testBar.appendChild(testBtn);
    root.appendChild(testBar);

    var pickerState = {
      lines: [],
      order: [],
      untested: [],
      query: textOf(config.initialQuery),
      locked: false,
      testing: false,
      testingLines: [],
      structureSig: '',
      rowsByName: Object.create(null)
    };
    searchInput.value = pickerState.query;

    function isDisabled() {
      return pickerState.locked || pickerState.testing;
    }

    function roleLabel(index) {
      return index === 0 ? '主线路' : ('备用 ' + index);
    }

    function renderTestBadge(targetEl, lineObj, isUntested, inTesting) {
      clear(targetEl);
      if (isUntested) {
        targetEl.hidden = false;
        targetEl.className = 'line-opt-test is-untested';
        targetEl.textContent = '需先测试';
        return;
      }
      if (lineObj && lineObj.test) {
        targetEl.hidden = false;
        if (lineObj.test.ok) {
          targetEl.className = 'line-opt-test is-ok';
          targetEl.appendChild(make('span', 'line-test-dot'));
          targetEl.appendChild(document.createTextNode(formatLineTestSuccess(lineObj.test, lineObj)));
        } else {
          targetEl.className = 'line-opt-test is-fail';
          targetEl.textContent = formatLineTestFailure(lineObj.test);
        }
        return;
      }
      if (inTesting) {
        targetEl.hidden = false;
        targetEl.className = 'line-opt-test is-pending';
        targetEl.textContent = '测试中…';
        return;
      }
      targetEl.hidden = true;
    }

    function syncRowMeta() {
      Object.keys(pickerState.rowsByName).forEach(function (name) {
        var entry = pickerState.rowsByName[name];
        var lineObj = findLineNamed(pickerState.lines, name);
        if (!lineObj) {
          return;
        }
        var hasUsed = lineObj.usedBy.length > 0;
        if (hasUsed) {
          entry.usedEl.hidden = false;
          entry.usedEl.textContent = '已被 ' + lineObj.usedBy.join('、') + ' 使用';
        } else {
          entry.usedEl.hidden = true;
          entry.usedEl.textContent = '';
        }
        var isUntested = pickerState.untested.indexOf(name) >= 0;
        var inTesting = pickerState.testing && pickerState.testingLines.indexOf(name) >= 0;
        renderTestBadge(entry.testEl, lineObj, isUntested, inTesting);
        entry.metaEl.hidden = entry.usedEl.hidden && entry.testEl.hidden;
      });
    }

    function syncSelectionUI() {
      var order = pickerState.order;
      var full = order.length >= maxLines;
      var disabledAll = isDisabled();

      Object.keys(pickerState.rowsByName).forEach(function (name) {
        var entry = pickerState.rowsByName[name];
        var idx = order.indexOf(name);
        var chosen = idx >= 0;
        entry.check.checked = chosen;
        entry.check.disabled = disabledAll || (!chosen && full);
        entry.row.classList.toggle('is-selected', chosen);
        entry.row.classList.toggle('is-disabled', entry.check.disabled);
        if (chosen) {
          entry.badge.hidden = false;
          entry.badge.textContent = roleLabel(idx);
          entry.badge.classList.toggle('is-main', idx === 0);
        } else {
          entry.badge.hidden = true;
          entry.badge.textContent = '';
          entry.badge.classList.remove('is-main');
        }
      });
    }

    function capturePicksFocus() {
      var active = document.activeElement;
      if (!active || !picksListEl.contains(active)) {
        return null;
      }
      var row = active.closest ? active.closest('.line-pick-row') : null;
      if (!row) {
        return null;
      }
      var lineName = row.getAttribute('data-line');
      var action = active.getAttribute('data-action');
      return lineName && action ? { line: lineName, action: action } : null;
    }

    function restorePicksFocus(target) {
      if (!target || !target.line) {
        return;
      }
      var rows = picksListEl.querySelectorAll('.line-pick-row');
      var i;
      for (i = 0; i < rows.length; i += 1) {
        if (rows[i].getAttribute('data-line') !== target.line) {
          continue;
        }
        var preferred = rows[i].querySelector('button[data-action="' + target.action + '"]');
        if (preferred && !preferred.disabled) {
          focusIfPossible(preferred);
          return;
        }
        var buttons = rows[i].querySelectorAll('button');
        var j;
        for (j = 0; j < buttons.length; j += 1) {
          if (!buttons[j].disabled) {
            focusIfPossible(buttons[j]);
            return;
          }
        }
        return;
      }
    }

    function renderPicks() {
      var focusTarget = capturePicksFocus();
      var prevScroll = picksListEl.scrollTop;
      var order = pickerState.order;
      var disabledAll = isDisabled();

      picksCountEl.textContent = order.length >= maxLines
        ? ('已选 ' + order.length + '/' + maxLines + '（已满）')
        : ('已选 ' + order.length + '/' + maxLines);
      picksCountEl.classList.toggle('is-full', order.length >= maxLines);

      clear(picksListEl);
      if (order.length === 0) {
        picksListEl.appendChild(make('p', 'line-picker-picks-empty', '还没有选择线路，勾选上面的线路即可'));
        return;
      }

      order.forEach(function (name, index) {
        var lineObj = findLineNamed(pickerState.lines, name);
        var isUntested = pickerState.untested.indexOf(name) >= 0;
        var inTesting = pickerState.testing && pickerState.testingLines.indexOf(name) >= 0;

        var row = make('div', 'line-pick-row' + (index === 0 ? ' is-main' : '') + (isUntested ? ' is-untested' : ''));
        row.setAttribute('role', 'listitem');
        row.setAttribute('data-line', name);

        row.appendChild(make('span', 'line-pick-role' + (index === 0 ? ' is-main' : ''), roleLabel(index)));

        var nameSpan = make('span', 'line-pick-name', name);
        nameSpan.title = name;
        row.appendChild(nameSpan);

        var statusSpan = make('span', 'line-pick-status');
        renderTestBadge(statusSpan, lineObj, isUntested, inTesting);
        row.appendChild(statusSpan);

        var actions = make('div', 'line-pick-actions');

        var upBtn = make('button', 'icon-btn line-pick-btn');
        upBtn.type = 'button';
        upBtn.setAttribute('data-action', 'up');
        upBtn.setAttribute('aria-label', '上移 ' + name);
        upBtn.title = '上移';
        upBtn.disabled = disabledAll || index === 0;
        upBtn.appendChild(icon('ti-chevron-up'));
        upBtn.addEventListener('click', function () {
          moveOrder(name, -1);
        });
        actions.appendChild(upBtn);

        var downBtn = make('button', 'icon-btn line-pick-btn');
        downBtn.type = 'button';
        downBtn.setAttribute('data-action', 'down');
        downBtn.setAttribute('aria-label', '下移 ' + name);
        downBtn.title = '下移';
        downBtn.disabled = disabledAll || index === order.length - 1;
        downBtn.appendChild(icon('ti-chevron-down'));
        downBtn.addEventListener('click', function () {
          moveOrder(name, 1);
        });
        actions.appendChild(downBtn);

        var removeBtn = make('button', 'icon-btn line-pick-btn');
        removeBtn.type = 'button';
        removeBtn.setAttribute('data-action', 'remove');
        removeBtn.setAttribute('aria-label', '移除 ' + name);
        removeBtn.title = '移除';
        removeBtn.disabled = disabledAll;
        removeBtn.appendChild(icon('ti-x'));
        removeBtn.addEventListener('click', function () {
          toggleLine(name);
        });
        actions.appendChild(removeBtn);

        row.appendChild(actions);
        picksListEl.appendChild(row);
      });

      picksListEl.scrollTop = prevScroll;
      restorePicksFocus(focusTarget);
    }

    function renderExitSummary() {
      var summary = buildExitSummaryText(pickerState.lines, pickerState.order);
      if (summary) {
        exitSummaryEl.textContent = '这个账号的出口：' + summary;
        exitSummaryEl.hidden = false;
      } else {
        exitSummaryEl.textContent = '';
        exitSummaryEl.hidden = true;
      }
    }

    function renderTestBar() {
      clear(testBtn);
      if (pickerState.testing) {
        testBtn.disabled = true;
        testBtn.appendChild(icon('ti-loader-2 spin'));
        testBtn.appendChild(document.createTextNode('正在测试…（每条约 10 秒）'));
      } else {
        testBtn.disabled = pickerState.locked || pickerState.order.length === 0;
        testBtn.appendChild(icon('ti-gauge'));
        testBtn.appendChild(document.createTextNode('测试所选线路'));
      }
    }

    function notifyOrderChanged() {
      syncSelectionUI();
      syncRowMeta();
      renderPicks();
      renderExitSummary();
      renderTestBar();
      if (typeof config.onChangeOrder === 'function') {
        config.onChangeOrder(pickerState.order.slice());
      }
    }

    function toggleLine(name) {
      if (isDisabled()) {
        return;
      }
      var idx = pickerState.order.indexOf(name);
      if (idx >= 0) {
        pickerState.order.splice(idx, 1);
        pickerState.untested = pickerState.untested.filter(function (item) {
          return item !== name;
        });
      } else {
        if (pickerState.order.length >= maxLines) {
          return;
        }
        pickerState.order.push(name);
      }
      notifyOrderChanged();
    }

    function moveOrder(name, delta) {
      if (isDisabled()) {
        return;
      }
      var idx = pickerState.order.indexOf(name);
      var target = idx + delta;
      if (idx < 0 || target < 0 || target >= pickerState.order.length) {
        return;
      }
      var moved = pickerState.order[idx];
      pickerState.order[idx] = pickerState.order[target];
      pickerState.order[target] = moved;
      notifyOrderChanged();
    }

    function renderList() {
      var groups = groupAccountLines(pickerState.lines, pickerState.query);
      var structureSig = JSON.stringify({
        empty: pickerState.lines.length === 0,
        groups: groups.map(function (group) {
          return {
            key: group.key,
            title: group.title,
            names: group.items.map(function (line) { return line.name; })
          };
        })
      });

      if (structureSig !== pickerState.structureSig) {
        pickerState.structureSig = structureSig;
        var prevScroll = listEl.scrollTop;
        clear(listEl);
        pickerState.rowsByName = Object.create(null);

        if (pickerState.lines.length === 0) {
          listEl.appendChild(make('p', 'line-picker-empty', '暂无候选线路'));
        } else if (groups.length === 0) {
          listEl.appendChild(make('p', 'line-picker-empty', '没有匹配的线路'));
        } else {
          groups.forEach(function (group) {
            var groupEl = make('div', 'line-group');
            var head = make('div', 'line-group-head');
            head.appendChild(make('span', 'line-group-title', group.title));
            head.appendChild(make('span', 'line-group-count', String(group.items.length)));
            groupEl.appendChild(head);

            group.items.forEach(function (line) {
              var row = make('label', 'line-opt');
              var check = document.createElement('input');
              check.type = 'checkbox';
              check.value = line.name;
              check.addEventListener('change', function () {
                toggleLine(line.name);
              });
              row.appendChild(check);

              var nameSpan = make('span', 'line-opt-name', line.name);
              nameSpan.title = line.name;
              row.appendChild(nameSpan);

              var badge = make('span', 'line-opt-badge');
              badge.hidden = true;
              row.appendChild(badge);

              var meta = make('span', 'line-opt-meta');
              var usedEl = make('span', 'line-opt-used');
              var testEl = make('span', 'line-opt-test');
              meta.appendChild(usedEl);
              meta.appendChild(testEl);
              row.appendChild(meta);

              pickerState.rowsByName[line.name] = {
                row: row,
                check: check,
                badge: badge,
                metaEl: meta,
                usedEl: usedEl,
                testEl: testEl
              };
              groupEl.appendChild(row);
            });

            listEl.appendChild(groupEl);
          });
        }
        listEl.scrollTop = prevScroll;
      }

      syncSelectionUI();
      syncRowMeta();
      renderPicks();
      renderExitSummary();
      renderTestBar();
    }

    searchInput.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') {
        event.preventDefault();
      }
    });

    searchInput.addEventListener('input', function () {
      pickerState.query = searchInput.value;
      if (typeof config.onSearch === 'function') {
        config.onSearch(pickerState.query);
      }
      renderList();
    });

    testBtn.addEventListener('click', function () {
      if (!testBtn.disabled && pickerState.order.length > 0 && typeof config.onTest === 'function') {
        config.onTest(pickerState.order.slice());
      }
    });

    return {
      root: root,
      searchInput: searchInput,
      testBtn: testBtn,
      update: function (opts) {
        pickerState.lines = Array.isArray(opts.lines) ? opts.lines : [];
        if (Object.prototype.hasOwnProperty.call(opts, 'order')) {
          pickerState.order = normalizeSelectedOrder(opts.order, pickerState.lines, maxLines);
        } else {
          pickerState.order = normalizeSelectedOrder(pickerState.order, pickerState.lines, maxLines);
        }
        if (Object.prototype.hasOwnProperty.call(opts, 'untested')) {
          pickerState.untested = Array.isArray(opts.untested) ? opts.untested.slice() : [];
        }
        if (opts.resetSearch) {
          pickerState.query = '';
          searchInput.value = '';
        } else if (typeof opts.query === 'string' && document.activeElement !== searchInput) {
          pickerState.query = opts.query;
          searchInput.value = opts.query;
        }
        pickerState.locked = !!opts.locked;
        pickerState.testing = !!opts.testing;
        pickerState.testingLines = Array.isArray(opts.testingLines) ? opts.testingLines.slice() : [];
        searchInput.disabled = isDisabled() || pickerState.lines.length === 0;
        renderList();
      },
      getOrder: function () {
        return pickerState.order.slice();
      }
    };
  }

  function isLineTestingPending() {
    return !!state.lineTestPending;
  }

  function pendingTestingLines() {
    if (!state.lineTestPending) {
      return [];
    }
    if (typeof state.lineTestPending === 'string') {
      return [state.lineTestPending];
    }
    return Array.isArray(state.lineTestPending.lines) ? state.lineTestPending.lines : [];
  }

  function refreshOpenLinePickers() {
    if (!hasAccountsData(state.view)) {
      return;
    }
    var accounts = state.view.accounts;
    var lines = normalizeAccountLines(accounts.lines);
    var recovering = accounts.recovering === true;
    var switching = accounts.switching && typeof accounts.switching === 'object' ? accounts.switching : null;
    var locked = !!state.busy || recovering || !!switching;

    syncAddLineControl(accounts, false);
    if (state.editInlineRefs && lines !== null) {
      state.editInlineRefs.updateLines(lines, locked);
    }
  }

  function startLinesTest(lineNames) {
    var targetList = normalizeSelectedOrder(lineNames, null, MAX_ACCOUNT_LINES);
    if (targetList.length === 0 || state.lineTestPending) {
      return;
    }
    state.addUntestedLines = state.addUntestedLines.filter(function (name) {
      return targetList.indexOf(name) < 0;
    });
    if (state.accountEdit && Array.isArray(state.accountEdit.untestedLines)) {
      state.accountEdit.untestedLines = state.accountEdit.untestedLines.filter(function (name) {
        return targetList.indexOf(name) < 0;
      });
    }
    state.lineTestPending = { mode: 'multi', lines: targetList };
    refreshOpenLinePickers();
    send('testAccountLines', { lines: JSON.stringify(targetList) });
  }

  function syncAddLineControl(accounts, resetDefault) {
    if (!el.accountsAddLineInput || !state.addLinePicker) {
      return;
    }
    var recovering = !!(accounts && accounts.recovering === true);
    var switching = accounts && accounts.switching && typeof accounts.switching === 'object' ? accounts.switching : null;
    var locked = !!state.busy || recovering || !!switching;
    var isTesting = isLineTestingPending();
    var lines = normalizeAccountLines(accounts && accounts.lines);

    if (lines === null) {
      el.accountsAddLineInput.hidden = false;
      el.accountsAddLineInput.id = 'accounts-add-line';
      state.addLinePicker.root.hidden = true;
      state.addLinePicker.searchInput.removeAttribute('id');
      el.accountsAddAllUsedHint.hidden = true;
      if (el.accountsAddTestHint) {
        el.accountsAddTestHint.hidden = true;
      }
      el.accountsAddLine = el.accountsAddLineInput;
      el.accountsAddSubmit.disabled = locked || isTesting;
      state.addLinesSig = '';
      return;
    }

    el.accountsAddLineInput.hidden = true;
    el.accountsAddLineInput.removeAttribute('id');
    state.addLinePicker.root.hidden = false;
    state.addLinePicker.searchInput.id = 'accounts-add-line';
    el.accountsAddLine = state.addLinePicker.searchInput;

    if (resetDefault) {
      state.addSelectedLines = [];
      state.addUntestedLines = [];
    } else {
      state.addSelectedLines = normalizeSelectedOrder(state.addSelectedLines, lines, MAX_ACCOUNT_LINES);
      state.addUntestedLines = state.addUntestedLines.filter(function (name) {
        return state.addSelectedLines.indexOf(name) >= 0;
      });
    }

    state.addLinePicker.update({
      lines: lines,
      order: state.addSelectedLines,
      untested: state.addUntestedLines,
      locked: locked,
      testing: isTesting,
      testingLines: pendingTestingLines(),
      resetSearch: !!resetDefault
    });

    var allTestedOk = areSelectedLinesTestedOk(lines, state.addSelectedLines, state.addUntestedLines);
    el.accountsAddSubmit.disabled = locked || isTesting || !allTestedOk;
    if (el.accountsAddTestHint) {
      el.accountsAddTestHint.hidden = allTestedOk;
    }
    el.accountsAddAllUsedHint.hidden = !areAllLinesUsed(lines);
  }

  function dotToneClass(color) {
    var key = textOf(color).toLowerCase();
    if (Object.prototype.hasOwnProperty.call(ACCOUNT_DOT_TONES, key)) {
      return ACCOUNT_DOT_TONES[key];
    }
    var sum = 0;
    var i;
    for (i = 0; i < key.length; i += 1) {
      sum += key.charCodeAt(i);
    }
    return 'tone-' + (sum % 6);
  }

  function findAccount(items, id) {
    var i;
    for (i = 0; i < items.length; i += 1) {
      if (items[i] && items[i].id === id) {
        return items[i];
      }
    }
    return null;
  }

  function setAccountsNotice(message) {
    var recoveryFailed = state.view && state.view.accounts && state.view.accounts.recoveryFailed === true;
    state.accountsNotice = recoveryFailed ? '' : textOf(message);
    el.accountsNoticeText.textContent = state.accountsNotice;
    el.accountsNotice.hidden = !state.accountsNotice;
  }

  function setAddFormOpen(open) {
    state.accountAddOpen = !!open;
    el.accountsAddForm.hidden = !state.accountAddOpen;
    el.accountsAddToggle.className = state.accountAddOpen ? 'btn small' : 'btn primary small';
    el.accountsAddError.hidden = true;
    el.accountsAddError.textContent = '';
    if (state.accountAddOpen) {
      var accounts = hasAccountsData(state.view) ? state.view.accounts : null;
      syncAddLineControl(accounts, true);
      el.accountsAddName.focus();
    } else {
      state.addSelectedLines = [];
      state.addUntestedLines = [];
      el.accountsAddName.value = '';
      if (el.accountsAddLineInput) {
        el.accountsAddLineInput.value = '';
      }
      if (state.addLinePicker) {
        state.addLinePicker.update({
          lines: [],
          order: [],
          untested: [],
          locked: false,
          testing: isLineTestingPending(),
          testingLines: pendingTestingLines(),
          resetSearch: true
        });
      }
    }
  }

  function isRollbackSwitching(switching) {
    if (!switching || typeof switching !== 'object') {
      return false;
    }
    var step = textOf(switching.step);
    return step === 'rollback' || step.indexOf('rollback-') === 0;
  }

  function isRecoveringBusy(busy) {
    // A normal start is not a recovery; the session switches to '正在恢复账号…' when one is needed.
    return busy === '正在恢复账号…';
  }

  function resolveAccountBannerKind(view, accounts) {
    if (!accounts) {
      return 'none';
    }
    if (accounts.recoveryFailed === true) {
      return 'recoveryFailed';
    }
    if (accounts.switching && typeof accounts.switching === 'object') {
      return 'switching';
    }
    var busy = view ? textOf(view.busy) : '';
    var busyAsRecovering = busy === '正在恢复账号…'
      || (accounts.enabled === true && isRecoveringBusy(busy));
    if (accounts.recovering === true || busyAsRecovering) {
      return 'recovering';
    }
    if (textOf(accounts.consistency) === 'mismatch') {
      return 'mismatch';
    }
    return 'none';
  }

  function isBannerIconElement(node, banner) {
    if (!node || node.nodeType !== 1) {
      return false;
    }
    if (node.classList.contains('ti')
        || node.classList.contains('account-banner-ic')
        || node.getAttribute('aria-hidden') === 'true') {
      return true;
    }
    var cur = node.parentElement;
    while (cur && cur !== banner) {
      if (cur.classList && cur.classList.contains('account-banner-ic')) {
        return true;
      }
      if (cur.getAttribute && cur.getAttribute('aria-hidden') === 'true') {
        return true;
      }
      cur = cur.parentElement;
    }
    return !!node.querySelector('.ti');
  }

  function setBannerText(banner, text) {
    if (!banner) {
      return;
    }
    /* 跳过图标占位节点，仅更新主文本并隐藏其余副文本节点。 */
    var nodes = banner.querySelectorAll('.account-banner-text, p, span, strong');
    var candidates = [];
    var primary = null;
    var i;
    for (i = 0; i < nodes.length; i += 1) {
      var elItem = nodes[i];
      if (isBannerIconElement(elItem, banner)) {
        continue;
      }
      if (elItem.querySelector('p, span, strong, div')) {
        continue;
      }
      candidates.push(elItem);
      if (!primary && elItem.classList.contains('account-banner-text')) {
        primary = elItem;
      }
    }
    if (candidates.length > 0) {
      if (!primary) {
        primary = candidates[0];
      }
      primary.hidden = false;
      primary.textContent = text;
      for (i = 0; i < candidates.length; i += 1) {
        if (candidates[i] !== primary) {
          candidates[i].textContent = '';
          candidates[i].hidden = true;
        }
      }
      return;
    }
    for (i = 0; i < banner.childNodes.length; i += 1) {
      var node = banner.childNodes[i];
      if (node.nodeType === 3 && node.nodeValue && node.nodeValue.trim()) {
        var leading = (/^\s*/.exec(node.nodeValue) || [''])[0];
        node.nodeValue = leading + text;
        return;
      }
    }
    banner.textContent = text;
  }

  function isDesktopSwapEnabled(accounts) {
    return !!(accounts && accounts.desktopSwap && typeof accounts.desktopSwap === 'object'
      && accounts.desktopSwap.enabled === true);
  }

  function formatTimeZoneDisplay(tz) {
    if (!tz || typeof tz !== 'object') {
      return '';
    }
    return textOf(tz.display).trim() || textOf(tz.target).trim();
  }

  function extractCityFromDisplay(display) {
    var raw = textOf(display).trim();
    if (!raw) {
      return '';
    }
    var body = raw.replace(/^[（(]\s*UTC[^）)]*[）)]\s*/i, '').trim();
    if (!body) {
      return raw;
    }
    if (/时间|世界时/.test(body)) {
      return raw;
    }
    var parts = body.split(/[，,、]+/).map(function (part) {
      return part.trim();
    }).filter(Boolean);
    return parts.length > 0 ? parts[parts.length - 1] : raw;
  }

  function formatSwitchingTimeZoneSub(accounts, switching) {
    var mode = textOf(switching && switching.timeZone).trim();
    if (!mode) {
      return '';
    }
    if (mode === 'keep') {
      return '保持不变';
    }
    if (mode === 'auto') {
      return '自动';
    }
    if (mode === 'later') {
      return '切换完成后询问';
    }
    if (mode === 'switch') {
      var items = accounts && Array.isArray(accounts.items) ? accounts.items : [];
      var target = findAccount(items, textOf(switching.to));
      var display = formatTimeZoneDisplay(target && target.timeZone);
      var city = extractCityFromDisplay(display);
      return city ? ('改为 ' + city) : '改为目标时区';
    }
    return '';
  }

  function proceedSwitchAccount(targetId, targetItem, resolvedTz) {
    var accounts = hasAccountsData(state.view) ? state.view.accounts : null;
    if (!accounts || !targetId) {
      return;
    }
    var desktopSwap = isDesktopSwapEnabled(accounts);
    var rawTz = resolvedTz !== undefined
      ? resolvedTz
      : (targetItem ? targetItem.timeZone : null);
    var itemTz = rawTz && typeof rawTz === 'object' ? rawTz : null;
    var askTimeZone = !!(itemTz && itemTz.sameOffset === false);
    if (!desktopSwap && !askTimeZone) {
      send('switchAccount', { id: targetId });
      return;
    }
    if (state.confirmMode === 'backend') {
      state.preserveNoticeOnce = false;
      return;
    }
    var targetName = targetItem ? textOf(targetItem.name) : '';
    var tzDisplay = askTimeZone ? (formatTimeZoneDisplay(itemTz) || '目标时区') : '';
    var title = desktopSwap
      ? (targetName ? ('切换到「' + targetName + '」？') : '切换账号？')
      : (targetName ? ('切换到「' + targetName + '」') : '切换账号');
    openConfirm({
      title: title,
      text: desktopSwap ? '切换前需要关闭 Claude Desktop，并切换它的本地工作区数据。继续吗？' : '',
      okText: '切换',
      okTone: 'primary',
      radios: askTimeZone ? [
        { value: 'switch', label: '把电脑时区改为 ' + tzDisplay, checked: true },
        { value: 'keep', label: '保持现在的时区' }
      ] : null,
      checkboxText: desktopSwap ? '切换后打开 Claude Desktop' : '',
      checkboxChecked: true,
      onOk: function (openDesktop, tzChoiceValue) {
        var args = { id: targetId };
        if (desktopSwap) {
          args.openDesktop = openDesktop ? 'true' : 'false';
        }
        if (askTimeZone && (tzChoiceValue === 'switch' || tzChoiceValue === 'keep')) {
          args.timeZone = tzChoiceValue;
        }
        send('switchAccount', args);
      },
      onCancel: function () {
        state.preserveNoticeOnce = false;
      }
    });
  }

  function requestSwitchAccount(targetId, targetItem) {
    var accounts = hasAccountsData(state.view) ? state.view.accounts : null;
    if (!accounts || !targetId || state.prepareSwitchId) {
      return;
    }
    if (targetItem && targetItem.timeZone === null) {
      state.prepareSwitchId = targetId;
      state.prepareSwitchItem = targetItem;
      state.preserveNoticeOnce = false;
      setAccountsNotice('');
      state.accountsListSig = '';
      renderAccounts(state.view);
      send('prepareSwitch', { id: targetId });
      return;
    }
    proceedSwitchAccount(targetId, targetItem);
  }

  function renderSwitchingCard(accounts, switching) {
    if (!switching) {
      el.accountsSwitching.hidden = true;
      if (el.accountsSwitchHint) {
        el.accountsSwitchHint.hidden = true;
        el.accountsSwitchHint.textContent = '';
      }
      return;
    }

    el.accountsSwitching.hidden = false;
    var step = textOf(switching.step);
    var desktopSwapEnabled = isDesktopSwapEnabled(accounts);
    var steps = desktopSwapEnabled ? SWITCH_STEPS_DESKTOP : SWITCH_STEPS;
    var rollbackTarget = Object.prototype.hasOwnProperty.call(ROLLBACK_STEP_LABELS, step)
      ? ROLLBACK_STEP_LABELS[step]
      : '';
    var isRollback = isRollbackSwitching(switching);
    el.accountsSwitching.className = 'accounts-switch-card' + (isRollback ? ' is-rollback' : '');
    el.accountsSwitchIcon.className = isRollback ? 'ti ti-arrow-back-up' : 'ti ti-loader-2 spin';

    var items = Array.isArray(accounts.items) ? accounts.items : [];
    var target = findAccount(items, textOf(switching.to));
    var targetName = target ? textOf(target.name) : '';

    if (isRollback) {
      el.accountsSwitchTitle.textContent = '正在回到原来的账号…';
      var rawMsg = textOf(switching.message);
      if (desktopSwapEnabled && step === 'rollback-desktop') {
        el.accountsSwitchMsg.textContent = '正在把 Desktop 工作区放回原处';
      } else if (rollbackTarget) {
        if (rawMsg && rawMsg.indexOf(rollbackTarget) >= 0) {
          el.accountsSwitchMsg.textContent = rawMsg;
        } else if (rawMsg && rawMsg !== '正在回到原来的账号…') {
          el.accountsSwitchMsg.textContent = '正在撤回：' + rollbackTarget + '（' + rawMsg + '）';
        } else {
          el.accountsSwitchMsg.textContent = '正在撤回：' + rollbackTarget;
        }
      } else {
        el.accountsSwitchMsg.textContent = rawMsg || '正在恢复原账号的网络与设置';
      }
    } else {
      el.accountsSwitchTitle.textContent = targetName ? ('正在切换到「' + targetName + '」…') : '正在切换账号…';
      el.accountsSwitchMsg.textContent = textOf(switching.message);
    }
    el.accountsSwitchMsg.hidden = !el.accountsSwitchMsg.textContent;

    var hintText = textOf(switching.hint).trim();
    if (el.accountsSwitchHint) {
      el.accountsSwitchHint.textContent = hintText;
      el.accountsSwitchHint.hidden = !hintText;
    }

    var activeIdx = -1;
    var i;
    for (i = 0; i < steps.length; i += 1) {
      if (steps[i].key === step) {
        activeIdx = i;
        break;
      }
    }

    var tzSubText = formatSwitchingTimeZoneSub(accounts, switching);

    el.accountsSteps.classList.toggle('has-desktop', desktopSwapEnabled);
    clear(el.accountsSteps);
    steps.forEach(function (item, idx) {
      var cls = 'accounts-step';
      var iconName = 'ti-circle-dot';
      if (!isRollback && activeIdx >= 0) {
        if (idx < activeIdx) {
          cls += ' is-done';
          iconName = 'ti-check';
        } else if (idx === activeIdx) {
          cls += ' is-active';
          iconName = 'ti-loader-2 spin';
        }
      }
      var subText = item.key === 'timezone' ? tzSubText : '';
      var li = make('li', cls);
      li.title = subText ? (item.label + ' · ' + subText) : item.label;
      li.appendChild(icon(iconName));
      if (subText) {
        var body = make('span', 'accounts-step-body');
        body.appendChild(make('span', 'accounts-step-label', item.label));
        body.appendChild(make('span', 'accounts-step-sub', subText));
        li.appendChild(body);
      } else {
        li.appendChild(make('span', 'accounts-step-label', item.label));
      }
      el.accountsSteps.appendChild(li);
    });
  }

  function appendManualKycNote(container) {
    var note = make('div', 'account-kyc-note');
    note.appendChild(make('p', '', '1. 先在打开的页面里找组织 uuid（account.memberships[].organization.uuid）'));
    note.appendChild(make('p', '', '2. 再打开 https://claude.ai/api/organizations/<uuid>/kyc_status'));
    note.appendChild(make('p', '', '3. not_required / approved 表示无需 KYC，打不开或字段不同表示无法读取，不代表需要 KYC'));
    container.appendChild(note);
  }

  function buildManualKycSection(isOpen, locked, onToggle) {
    var manual = make('div', 'kyc-manual');
    var toggleBtn = make('button', 'kyc-manual-toggle');
    toggleBtn.type = 'button';
    toggleBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    toggleBtn.appendChild(icon(isOpen ? 'ti-chevron-down' : 'ti-chevron-right'));
    toggleBtn.appendChild(document.createTextNode('自动检查读不到时，手动查看'));
    toggleBtn.addEventListener('click', function () {
      if (typeof onToggle === 'function') {
        onToggle();
      }
    });
    manual.appendChild(toggleBtn);

    if (isOpen) {
      var manualBody = make('div', 'kyc-manual-body');
      var openBtn = make('button', 'link-btn kyc-link', '查看 KYC 状态');
      openBtn.type = 'button';
      openBtn.disabled = locked;
      openBtn.addEventListener('click', function () {
        if (!locked) {
          send('openKyc', {});
        }
      });
      manualBody.appendChild(openBtn);
      appendManualKycNote(manualBody);
      manual.appendChild(manualBody);
    }

    return manual;
  }

  function buildAccountLoginTag(loggedIn) {
    if (loggedIn === true) {
      return make('span', 'account-tag is-logged-in', '已登录');
    }
    if (loggedIn === false) {
      return make('span', 'account-tag is-unlogged', '未登录');
    }
    return null;
  }

  function normalizeAccountIdentity(item) {
    if (!item || typeof item !== 'object' || !item.identity || typeof item.identity !== 'object') {
      return null;
    }
    var idState = textOf(item.identity.state).trim();
    if (idState !== 'bound' && idState !== 'changed' && idState !== 'duplicate') {
      return null;
    }
    return {
      state: idState,
      duplicateWith: textOf(item.identity.duplicateWith).trim()
    };
  }

  function findCurrentAccount(accounts) {
    if (!accounts || accounts.enabled !== true || !Array.isArray(accounts.items)) {
      return null;
    }
    var activeId = textOf(accounts.active);
    return activeId ? findAccount(accounts.items, activeId) : null;
  }

  function buildAccountIdentityAlert(item, id, identity, locked) {
    if (!identity || (identity.state !== 'changed' && identity.state !== 'duplicate')) {
      return null;
    }
    var isDuplicate = identity.state === 'duplicate';
    var box = make('div', 'account-identity-alert' + (isDuplicate ? ' is-bad' : ''));
    var ic = make('span', 'account-identity-ic');
    ic.appendChild(icon('ti-alert-triangle'));
    box.appendChild(ic);

    var body = make('div', 'account-identity-body');
    var msg = isDuplicate
      ? '同一个 Claude 账号登录在两个账号配置里，会从两个出口出现。请在其中一个里退出 Claude，然后重新检查。'
      : '这里登录的 Claude 账号和之前绑定的不同。如果是你有意换的，点「改为绑定当前登录」；不是的话，请先退出后重新登录。';
    body.appendChild(make('p', 'account-identity-text', msg));

    if (identity.state === 'changed') {
      var confirmBtn = make('button', 'btn small account-identity-btn', '改为绑定当前登录');
      confirmBtn.type = 'button';
      confirmBtn.disabled = locked;
      confirmBtn.addEventListener('click', function () {
        if (locked || state.confirmMode === 'backend') {
          return;
        }
        openConfirm({
          title: '改为绑定当前登录的 Claude 账号？',
          text: '确认后，账号「' + (textOf(item.name) || id) + '」会绑定到这个资料里当前登录的 Claude 账号。如果这是你有意更换的账号再继续。',
          okText: '确认绑定',
          okTone: 'primary',
          command: { kind: 'confirmIdentity', args: { id: id } }
        });
      });
      body.appendChild(confirmBtn);
    }

    box.appendChild(body);
    return box;
  }

  function buildOpenLoginButton(locked, isPrimary) {
    var btn = make('button', isPrimary ? 'btn primary small' : 'btn small', '登录 Claude');
    btn.type = 'button';
    btn.disabled = locked || !!state.busy;
    btn.addEventListener('click', function () {
      if (!locked && !state.busy) {
        send('openAccountLogin', {});
      }
    });
    return btn;
  }

  function buildAccountLoginPrompt(locked) {
    var box = make('div', 'account-login-box');
    box.appendChild(buildOpenLoginButton(locked, true));
    box.appendChild(make('p', 'account-login-desc', '会在这个账号的专用浏览器里打开登录页，登录后回到这里检查 KYC'));
    return box;
  }

  function buildAccountKycBlock(locked, showLoginPrompt) {
    var wrap = make('div', 'account-kyc-wrap');
    if (showLoginPrompt) {
      wrap.appendChild(buildAccountLoginPrompt(locked));
    }
    wrap.appendChild(buildManualKycSection(state.kycOpen, locked, function () {
      state.kycOpen = !state.kycOpen;
      state.accountsListSig = '';
      if (state.view) {
        renderAccounts(state.view);
      }
    }));
    return wrap;
  }

  function buildAutoKycBlock(kyc, locked, onToggleManual) {
    var wrap = make('div', 'kyc-auto');
    var hasLoggedInField = Object.prototype.hasOwnProperty.call(kyc, 'loggedIn');
    var available = kyc.available !== false;
    var reason = textOf(kyc.reason);
    var running = kyc.running === true;
    var result = kyc.result && typeof kyc.result === 'object' ? kyc.result : null;

    var actions = make('div', 'kyc-actions');
    if (running) {
      var runningBtn = make('button', 'btn primary small');
      runningBtn.type = 'button';
      runningBtn.disabled = true;
      runningBtn.appendChild(icon('ti-loader-2 spin'));
      runningBtn.appendChild(document.createTextNode('正在检查…（约 20 秒）'));
      actions.appendChild(runningBtn);

      var cancelBtn = make('button', 'btn small', '取消');
      cancelBtn.type = 'button';
      cancelBtn.disabled = locked;
      cancelBtn.addEventListener('click', function () {
        if (!locked) {
          send('cancelKyc', {});
        }
      });
      actions.appendChild(cancelBtn);
    } else {
      var checkBtn = make('button', 'btn primary small', '检查 KYC 状态');
      checkBtn.type = 'button';
      checkBtn.disabled = locked || !available;
      if (!available && reason) {
        checkBtn.title = reason;
      }
      checkBtn.addEventListener('click', function () {
        if (!locked && available) {
          send('checkKyc', {});
        }
      });
      actions.appendChild(checkBtn);
      // The login prompt above the KYC block is the only login entry.
    }
    wrap.appendChild(actions);

    if (running) {
      wrap.appendChild(make('p', 'kyc-running-note', '正在用一个看不见的专用浏览器读取，不会打扰你正在用的窗口'));
    }

    if (!available && reason) {
      wrap.appendChild(make('p', 'kyc-reason', reason));
    }

    if (result) {
      var status = textOf(result.status);
      var badgeTone = 'is-unknown';
      var fallbackLabel = '无法读取';
      if (status === 'ok') {
        badgeTone = 'is-ok';
        fallbackLabel = '无需 KYC';
      } else if (status === 'required') {
        badgeTone = 'is-required';
        fallbackLabel = '需要 KYC';
      } else if (status === 'unrecognized') {
        badgeTone = 'is-unknown';
        fallbackLabel = '未识别的状态';
      }

      var resultBox = make('div', 'kyc-result');
      var resultRow = make('div', 'kyc-result-row');
      resultRow.appendChild(make('span', 'kyc-badge ' + badgeTone, textOf(result.label) || fallbackLabel));

      var checkedAt = textOf(result.checkedAt);
      if (checkedAt) {
        resultRow.appendChild(make('span', 'kyc-time', '检查于 ' + checkedAt));
      }

      var detail = textOf(result.detail);
      resultBox.appendChild(resultRow);

      if (detail && status !== 'ok') {
        resultBox.appendChild(make('p', 'kyc-detail', detail));
      }

      if (result.accountChanged === true) {
        var changed = make('p', 'kyc-changed');
        changed.appendChild(icon('ti-alert-triangle'));
        changed.appendChild(document.createTextNode('这次查到的登录账号和上次不同'));
        resultBox.appendChild(changed);
      }
      wrap.appendChild(resultBox);
    }

    wrap.appendChild(buildManualKycSection(state.kycManualOpen, locked, function () {
      state.kycManualOpen = !state.kycManualOpen;
      if (typeof onToggleManual === 'function') {
        onToggleManual();
      }
    }));
    return wrap;
  }

  function buildAccountRowMenu(item, isCurrent, locked) {
    var menu = make('div', 'account-row-menu');
    menu.setAttribute('role', 'menu');
    menu.setAttribute('aria-label', textOf(item.name) + ' 操作');

    var renameBtn = make('button', 'account-menu-btn');
    renameBtn.type = 'button';
    renameBtn.setAttribute('role', 'menuitem');
    renameBtn.disabled = locked;
    renameBtn.appendChild(icon('ti-edit'));
    renameBtn.appendChild(document.createTextNode('重命名'));
    renameBtn.addEventListener('click', function () {
      state.accountMenuId = null;
      state.accountEdit = {
        id: item.id,
        mode: 'rename',
        draftName: textOf(item.name),
        draftLine: '',
        draftBackups: '',
        error: ''
      };
      state.accountsListSig = '';
      renderAccounts(state.view);
    });
    menu.appendChild(renameBtn);

    var lineBtn = make('button', 'account-menu-btn');
    lineBtn.type = 'button';
    lineBtn.setAttribute('role', 'menuitem');
    lineBtn.disabled = locked;
    lineBtn.appendChild(icon('ti-route'));
    lineBtn.appendChild(document.createTextNode('修改线路'));
    lineBtn.addEventListener('click', function () {
      state.accountMenuId = null;
      var initialLines = extractItemLines(item);
      state.accountEdit = {
        id: item.id,
        mode: 'line',
        draftName: '',
        draftLinesText: initialLines.join(', '),
        draftLines: initialLines,
        draftLineSearch: '',
        untestedLines: [],
        error: ''
      };
      state.editInlineRefs = null;
      state.accountsListSig = '';
      state.accountsListBaseSig = '';
      renderAccounts(state.view);
    });
    menu.appendChild(lineBtn);

    var delBtn = make('button', 'account-menu-btn danger');
    delBtn.type = 'button';
    delBtn.setAttribute('role', 'menuitem');
    var cantDelete = isCurrent || item.isOwner === true;
    delBtn.disabled = locked || cantDelete;
    if (isCurrent) {
      delBtn.title = '当前账号不能删除，请先切换到其他账号';
    } else if (item.isOwner === true) {
      delBtn.title = '归属账号（Desktop / Code）不能删除';
    }
    delBtn.appendChild(icon('ti-trash'));
    delBtn.appendChild(document.createTextNode('删除'));
    delBtn.addEventListener('click', function () {
      if (locked || cantDelete || state.confirmMode === 'backend') {
        return;
      }
      state.accountMenuId = null;
      state.accountsListSig = '';
      renderAccounts(state.view);
      openConfirm({
        title: '删除账号？',
        text: '账号「' + textOf(item.name) + '」会移到回收区，登录资料不会立即删除。继续吗？',
        okText: '移到回收区',
        command: { kind: 'removeAccount', args: { id: item.id } }
      });
    });
    menu.appendChild(delBtn);

    return menu;
  }

  function buildInlineLineSelectFields(form, edit, locked, lines, errEl, onSyncSubmit) {
    form.classList.add('is-line-select');
    edit.draftLines = normalizeSelectedOrder(edit.draftLines, lines, MAX_ACCOUNT_LINES);
    if (!Array.isArray(edit.untestedLines)) {
      edit.untestedLines = [];
    }

    var primaryField = make('div', 'account-inline-field');
    var primaryLabel = make('label', 'account-inline-label', '账号线路（最多 ' + MAX_ACCOUNT_LINES + ' 条）');
    var searchId = 'account-edit-line-' + textOf(edit.id);
    primaryLabel.setAttribute('for', searchId);
    primaryField.appendChild(primaryLabel);

    var currentLines = lines;
    var currentLocked = locked;

    var picker = createLinePicker({
      max: MAX_ACCOUNT_LINES,
      searchId: searchId,
      searchAriaLabel: '搜索线路',
      listAriaLabel: '选择线路（最多 ' + MAX_ACCOUNT_LINES + ' 条）',
      initialQuery: textOf(edit.draftLineSearch),
      onSearch: function (query) {
        edit.draftLineSearch = query;
      },
      onChangeOrder: function (nextOrder) {
        edit.draftLines = nextOrder;
        edit.untestedLines = edit.untestedLines.filter(function (name) {
          return nextOrder.indexOf(name) >= 0;
        });
        if (edit.error) {
          edit.error = '';
          errEl.hidden = true;
          errEl.textContent = '';
        }
        if (typeof onSyncSubmit === 'function') {
          onSyncSubmit(currentLines, currentLocked);
        }
      },
      onTest: function (order) {
        edit.error = '';
        errEl.hidden = true;
        errEl.textContent = '';
        startLinesTest(order);
      }
    });
    picker.update({
      lines: currentLines,
      order: edit.draftLines,
      untested: edit.untestedLines,
      locked: currentLocked,
      testing: isLineTestingPending(),
      testingLines: pendingTestingLines()
    });
    primaryField.appendChild(picker.root);

    var allUsedHint = make('p', 'accounts-line-hint', ALL_LINES_USED_MSG);
    allUsedHint.hidden = !areAllLinesUsed(currentLines);
    primaryField.appendChild(allUsedHint);
    form.appendChild(primaryField);

    return {
      picker: picker,
      updateLines: function (nextLines, nextLocked) {
        currentLines = nextLines;
        currentLocked = nextLocked;
        edit.draftLines = normalizeSelectedOrder(edit.draftLines, currentLines, MAX_ACCOUNT_LINES);
        edit.untestedLines = edit.untestedLines.filter(function (name) {
          return edit.draftLines.indexOf(name) >= 0;
        });
        picker.update({
          lines: currentLines,
          order: edit.draftLines,
          untested: edit.untestedLines,
          locked: currentLocked,
          testing: isLineTestingPending(),
          testingLines: pendingTestingLines()
        });
        allUsedHint.hidden = !areAllLinesUsed(currentLines);
        if (typeof onSyncSubmit === 'function') {
          onSyncSubmit(currentLines, currentLocked);
        }
      }
    };
  }

  function buildAccountInlineForm(item, edit, locked, accounts) {
    var form = make('form', 'account-inline-form');
    var errEl = make('p', 'account-inline-error');
    errEl.hidden = !edit.error;
    errEl.textContent = edit.error || '';
    var lines = edit.mode === 'line' ? normalizeAccountLines(accounts && accounts.lines) : null;
    var inlineLineCtrl = null;
    var editTestHint = null;
    var saveBtn = make('button', 'btn primary small', '保存');
    saveBtn.type = 'submit';

    function syncEditSubmitState(curLines, curLocked) {
      if (curLines === null) {
        saveBtn.disabled = curLocked;
        return;
      }
      var isTesting = isLineTestingPending();
      var allTestedOk = areSelectedLinesTestedOk(curLines, edit.draftLines, edit.untestedLines);
      saveBtn.disabled = curLocked || isTesting || !allTestedOk;
      if (editTestHint) {
        editTestHint.hidden = allTestedOk;
      }
    }

    if (edit.mode === 'rename') {
      state.editInlineRefs = null;
      var nameInput = make('input', 'input');
      nameInput.type = 'text';
      nameInput.maxLength = 20;
      nameInput.placeholder = '输入新名称（1–20 字）';
      nameInput.value = edit.draftName;
      nameInput.disabled = locked;
      nameInput.setAttribute('aria-label', '新账号名称');
      nameInput.addEventListener('input', function () {
        edit.draftName = nameInput.value;
      });
      form.appendChild(nameInput);
    } else if (lines !== null) {
      inlineLineCtrl = buildInlineLineSelectFields(form, edit, locked, lines, errEl, syncEditSubmitState);
    } else {
      state.editInlineRefs = null;
      var linesInput = make('input', 'input');
      linesInput.type = 'text';
      linesInput.placeholder = '线路名（逗号分隔，最多 5 条）';
      linesInput.value = textOf(edit.draftLinesText);
      linesInput.disabled = locked;
      linesInput.setAttribute('aria-label', '账号的线路名');
      linesInput.addEventListener('input', function () {
        edit.draftLinesText = linesInput.value;
      });
      form.appendChild(linesInput);
    }

    var cancelBtn = make('button', 'btn small', '取消');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', function () {
      state.accountEdit = null;
      state.editInlineRefs = null;
      state.accountsListSig = '';
      state.accountsListBaseSig = '';
      renderAccounts(state.view);
    });

    if (inlineLineCtrl) {
      editTestHint = make('span', 'accounts-test-hint', EDIT_TEST_HINT_MSG);
      syncEditSubmitState(lines, locked);
      state.editInlineRefs = {
        accountId: item.id,
        picker: inlineLineCtrl.picker,
        errEl: errEl,
        saveBtn: saveBtn,
        testHint: editTestHint,
        updateLines: function (nextLines, nextLocked) {
          inlineLineCtrl.updateLines(nextLines, nextLocked);
        }
      };
    } else {
      saveBtn.disabled = locked;
    }

    if (lines !== null) {
      var actionsRow = make('div', 'account-inline-actions');
      actionsRow.appendChild(editTestHint);
      actionsRow.appendChild(cancelBtn);
      actionsRow.appendChild(saveBtn);
      form.appendChild(actionsRow);
    } else {
      form.appendChild(cancelBtn);
      form.appendChild(saveBtn);
    }
    form.appendChild(errEl);

    form.addEventListener('submit', function (event) {
      event.preventDefault();
      if (locked || saveBtn.disabled) {
        return;
      }
      if (edit.mode === 'rename') {
        var nextName = validateAccountName(edit.draftName);
        if (!nextName) {
          edit.error = '账号名称请用 1–20 个字';
          errEl.textContent = edit.error;
          errEl.hidden = false;
          return;
        }
        edit.error = '';
        state.pendingFormClose = 'edit';
        send('renameAccount', { id: item.id, name: nextName });
        return;
      }

      var currentAccountsData = hasAccountsData(state.view) ? state.view.accounts : null;
      var currentLines = lines !== null ? normalizeAccountLines(currentAccountsData && currentAccountsData.lines) : null;
      var nextOrder = currentLines !== null
        ? normalizeSelectedOrder(edit.draftLines, currentLines, MAX_ACCOUNT_LINES)
        : normalizeBackups(edit.draftLinesText);
      if (nextOrder.length === 0) {
        edit.error = currentLines !== null ? '请至少选择 1 条线路' : '请输入线路名';
        errEl.textContent = edit.error;
        errEl.hidden = false;
        return;
      }
      if (nextOrder.length > MAX_ACCOUNT_LINES) {
        edit.error = '最多选择 ' + MAX_ACCOUNT_LINES + ' 条线路';
        errEl.textContent = edit.error;
        errEl.hidden = false;
        return;
      }
      edit.error = '';
      errEl.hidden = true;
      errEl.textContent = '';
      var args = {
        id: item.id,
        lines: JSON.stringify(nextOrder),
        ackShared: 'false'
      };
      state.pendingSharedAccount = { kind: 'setAccountLine', args: args, isAddForm: false };
      state.pendingFormClose = 'edit';
      send('setAccountLine', args);
    });

    return form;
  }

  function buildAccountRow(item, accounts, locked) {
    var id = textOf(item.id);
    var isCurrent = id && id === textOf(accounts.active);
    var lineValid = item.lineValid !== false;
    var sharedWith = Array.isArray(item.sharedWith) ? item.sharedWith.filter(function (x) {
      return typeof x === 'string' && x;
    }) : [];

    var row = make('li', 'account-row');
    var main = make('div', 'account-main');

    var left = make('div', 'account-left');
    left.appendChild(make('span', 'account-dot ' + dotToneClass(item.color)));

    var info = make('div', 'account-info');
    var titleLine = make('div', 'account-title-line');
    titleLine.appendChild(make('span', 'account-name', textOf(item.name) || id));

    if (isCurrent) {
      titleLine.appendChild(make('span', 'account-tag is-current', '当前'));
    }
    var loginTag = buildAccountLoginTag(item.loggedIn);
    if (loginTag) {
      if (item.loggedIn === false && !isCurrent) {
        loginTag.title = '切换到此账号后登录';
      }
      titleLine.appendChild(loginTag);
    }
    var identity = normalizeAccountIdentity(item);
    if (identity) {
      if (identity.state === 'bound') {
        titleLine.appendChild(make('span', 'account-tag is-identity-bound', '已绑定登录'));
      } else if (identity.state === 'changed') {
        titleLine.appendChild(make('span', 'account-tag is-warn', '登录的账号变了'));
      } else if (identity.state === 'duplicate') {
        var dupText = identity.duplicateWith
          ? ('与「' + identity.duplicateWith + '」登录的是同一个账号')
          : '与其他账号登录的是同一个账号';
        titleLine.appendChild(make('span', 'account-tag is-bad', dupText));
      }
    }
    if (item.isOwner === true) {
      titleLine.appendChild(make('span', 'account-tag is-owner', '主账号（Desktop / Code）'));
    }
    var desktopMode = textOf(item.desktop);
    if (desktopMode === 'own') {
      titleLine.appendChild(make('span', 'account-tag is-desktop-own', 'Desktop：独立'));
    } else if (desktopMode === 'owner-only' && item.isOwner !== true) {
      var ownerAcc = null;
      var allAccounts = state.view && state.view.accounts && Array.isArray(state.view.accounts.items) ? state.view.accounts.items : [];
      for (var oi = 0; oi < allAccounts.length; oi += 1) {
        if (allAccounts[oi] && allAccounts[oi].isOwner) { ownerAcc = allAccounts[oi]; break; }
      }
      var ownerLabel = ownerAcc && textOf(ownerAcc.name) ? ('「' + textOf(ownerAcc.name) + '」') : '主账号';
      titleLine.appendChild(make('span', 'account-tag is-desktop-owner-only', 'Desktop：仅属' + ownerLabel));
    } else if (desktopMode === 'new') {
      titleLine.appendChild(make('span', 'account-tag is-desktop-new', 'Desktop：首次切换时新建'));
    }
    if (!lineValid) {
      titleLine.appendChild(make('span', 'account-tag is-warn', '线路失效'));
    }
    if (sharedWith.length > 0) {
      titleLine.appendChild(make('span', 'account-tag is-warn', '与 ' + sharedWith.join('、') + ' 共用出口'));
    }
    info.appendChild(titleLine);

    var itemLines = extractItemLines(item);
    var lineText = itemLines.length === 0
      ? '未设置线路'
      : (itemLines.length === 1
        ? itemLines[0]
        : itemLines[0] + '（+ ' + (itemLines.length - 1) + ' 条备用）');
    var exitText = textOf(item.exitSummary).trim() || textOf(item.exitRegion).trim();
    var metaEl = make('span', 'account-meta', exitText ? (lineText + ' · ' + exitText) : lineText);
    if (itemLines.length > 1) {
      metaEl.title = itemLines.join(' → ');
    }
    info.appendChild(metaEl);
    if (!isCurrent && item.loggedIn === false) {
      info.appendChild(make('span', 'account-login-hint', '切换到此账号后登录'));
    }
    left.appendChild(info);
    main.appendChild(left);

    var identityBlocked = !!(identity && (identity.state === 'changed' || identity.state === 'duplicate'));
    var canSwitch = lineValid && !identityBlocked;
    var preparingId = state.prepareSwitchId;
    var isPreparingThis = !!(preparingId && preparingId === id);
    var isPreparingAny = !!preparingId;
    var actions = make('div', 'account-actions');
    if (!isCurrent) {
      var switchBtn = make('button', 'btn small');
      switchBtn.type = 'button';
      if (isPreparingThis) {
        switchBtn.appendChild(icon('ti-loader-2 spin'));
        switchBtn.appendChild(make('span', '', '正在检查线路…'));
      } else {
        switchBtn.textContent = '切换到此账号';
      }
      switchBtn.disabled = locked || !canSwitch || isPreparingAny;
      if (!lineValid) {
        switchBtn.title = '该账号线路已失效，请先修改线路';
      } else if (identity && identity.state === 'changed') {
        switchBtn.title = '这个资料里登录的 Claude 账号和之前绑定的不同，请先确认或重新登录';
      } else if (identity && identity.state === 'duplicate') {
        switchBtn.title = '与另一个资料登录的是同一个 Claude 账号，请先在其中一个资料里退出';
      }
      switchBtn.addEventListener('click', function () {
        if (!locked && canSwitch && !state.prepareSwitchId) {
          state.accountMenuId = null;
          state.accountEdit = null;
          requestSwitchAccount(id, item);
        }
      });
      actions.appendChild(switchBtn);
    }

    var menuOpen = state.accountMenuId === id;
    var moreBtn = make('button', 'icon-btn');
    moreBtn.type = 'button';
    moreBtn.title = '更多操作';
    moreBtn.setAttribute('aria-label', textOf(item.name) + ' 更多操作');
    moreBtn.setAttribute('aria-expanded', menuOpen ? 'true' : 'false');
    moreBtn.disabled = locked;
    moreBtn.appendChild(icon('ti-dots'));
    moreBtn.addEventListener('click', function () {
      if (locked) {
        return;
      }
      state.accountEdit = null;
      state.accountMenuId = menuOpen ? null : id;
      state.accountsListSig = '';
      renderAccounts(state.view);
    });
    actions.appendChild(moreBtn);
    main.appendChild(actions);
    row.appendChild(main);

    var identityAlert = buildAccountIdentityAlert(item, id, identity, locked);
    if (identityAlert) {
      row.appendChild(identityAlert);
    }

    if (menuOpen) {
      row.appendChild(buildAccountRowMenu(item, isCurrent, locked));
    }
    if (state.accountEdit && state.accountEdit.id === id) {
      row.appendChild(buildAccountInlineForm(item, state.accountEdit, locked, accounts));
    }
    if (isCurrent) {
      var showLoginPrompt = item.loggedIn === false;
      if (hasKycData(state.view)) {
        var kycWrap = make('div', 'account-kyc-wrap');
        if (showLoginPrompt) {
          kycWrap.appendChild(buildAccountLoginPrompt(locked));
        }
        kycWrap.appendChild(buildAutoKycBlock(state.view.kyc, locked, function () {
          state.accountsListSig = '';
          if (state.view) {
            renderAccounts(state.view);
          }
        }));
        row.appendChild(kycWrap);
      } else {
        row.appendChild(buildAccountKycBlock(locked, showLoginPrompt));
      }
    }
    return row;
  }

  function renderAccountsList(accounts, locked) {
    var items = Array.isArray(accounts.items) ? accounts.items : [];
    var editSig = state.accountEdit ? (state.accountEdit.id + ':' + state.accountEdit.mode) : '';
    var baseSig = JSON.stringify({
      active: textOf(accounts.active),
      previous: textOf(accounts.previous),
      locked: locked,
      menuId: state.accountMenuId || '',
      edit: editSig,
      kycOpen: state.kycOpen,
      kycManualOpen: state.kycManualOpen,
      kyc: hasKycData(state.view) ? state.view.kyc : null,
      prepareSwitchId: state.prepareSwitchId || '',
      items: items
    });
    var lines = normalizeAccountLines(accounts.lines);
    var sig = JSON.stringify({ base: baseSig, lines: lines });

    if (sig === state.accountsListSig) {
      return;
    }

    if (baseSig === state.accountsListBaseSig
        && state.accountEdit && state.accountEdit.mode === 'line'
        && state.editInlineRefs && state.editInlineRefs.accountId === state.accountEdit.id
        && lines !== null) {
      state.accountsListSig = sig;
      state.editInlineRefs.updateLines(lines, locked);
      return;
    }

    state.accountsListBaseSig = baseSig;
    state.accountsListSig = sig;
    state.editInlineRefs = null;
    el.accountsList.classList.toggle('is-editing-line', !!(state.accountEdit && state.accountEdit.mode === 'line'));

    var scrollTop = el.accountsList.scrollTop;
    clear(el.accountsList);
    if (items.length === 0) {
      el.accountsList.appendChild(make('li', 'account-empty', '还没有账号'));
      return;
    }

    items.forEach(function (item) {
      if (!item || typeof item !== 'object') {
        return;
      }
      el.accountsList.appendChild(buildAccountRow(item, accounts, locked));
    });
    el.accountsList.scrollTop = scrollTop;
  }

  function renderStandaloneKyc(view, accounts, locked) {
    if (!accounts || accounts.enabled === true || !hasKycData(view)) {
      el.accountsKycCard.hidden = true;
      if (state.standaloneKycSig) {
        state.standaloneKycSig = '';
        clear(el.accountsKycBody);
      }
      return;
    }

    el.accountsKycCard.hidden = false;
    var sig = JSON.stringify({
      kyc: view.kyc,
      locked: locked,
      manualOpen: state.kycManualOpen
    });
    if (sig === state.standaloneKycSig) {
      return;
    }
    state.standaloneKycSig = sig;
    clear(el.accountsKycBody);
    var kyc = view.kyc;
    var hasLoggedInField = Object.prototype.hasOwnProperty.call(kyc, 'loggedIn');
    var loginTag = hasLoggedInField ? buildAccountLoginTag(kyc.loggedIn) : null;
    if (loginTag) {
      var head = make('div', 'standalone-kyc-head');
      head.appendChild(loginTag);
      el.accountsKycBody.appendChild(head);
    }
    if (hasLoggedInField && kyc.loggedIn === false) {
      el.accountsKycBody.appendChild(buildAccountLoginPrompt(locked));
    }
    el.accountsKycBody.appendChild(buildAutoKycBlock(kyc, locked, function () {
      state.standaloneKycSig = '';
      if (state.view) {
        renderAccounts(state.view);
      }
    }));
  }

  function formatLastErrorText(err) {
    var at = textOf(err.at).trim();
    var msg = textOf(err.message).trim();
    if (at && msg) {
      return '切换没有完成（' + at + '）：' + msg;
    }
    if (at) {
      return '切换没有完成（' + at + '）';
    }
    if (msg) {
      return '切换没有完成：' + msg;
    }
    return '切换没有完成';
  }

  function renderLastError(accounts, switching) {
    if (switching || (accounts && (accounts.recovering === true || accounts.recoveryFailed === true))) {
      el.accountsLastError.hidden = true;
      return;
    }
    if (switching && !state.wasSwitching) {
      state.lastErrorDismissed = false;
    }
    state.wasSwitching = !!switching;

    var err = accounts && accounts.lastError && typeof accounts.lastError === 'object'
      ? accounts.lastError
      : null;
    if (!err) {
      state.lastErrorSig = '';
      state.lastErrorDismissed = false;
      el.accountsLastError.hidden = true;
      return;
    }

    var sig = JSON.stringify({
      step: textOf(err.step),
      message: textOf(err.message),
      at: textOf(err.at),
      active: textOf(accounts.active)
    });
    if (sig !== state.lastErrorSig) {
      state.lastErrorSig = sig;
      state.lastErrorDismissed = false;
    }

    if (state.lastErrorDismissed) {
      el.accountsLastError.hidden = true;
      return;
    }

    el.accountsLastErrorText.textContent = formatLastErrorText(err);
    el.accountsLastError.hidden = false;
  }

  function renderDesktopSwapCard(accounts, locked) {
    if (!el.accountsExpCard) {
      return;
    }
    var ds = accounts && accounts.desktopSwap && typeof accounts.desktopSwap === 'object'
      ? accounts.desktopSwap
      : null;
    if (!ds) {
      el.accountsExpCard.hidden = true;
      return;
    }

    el.accountsExpCard.hidden = false;
    var enabled = ds.enabled === true;
    var passed = ds.experimentsPassed !== false;
    var available = ds.available !== false;
    var reason = textOf(ds.reason).trim();

    el.accountsExpToggle.checked = enabled;
    el.accountsExpToggle.disabled = locked || !passed || !available;

    if (ds.experimentsPassed === false) {
      el.accountsExpNote.textContent = '这个功能还在测试，暂时不能打开';
      el.accountsExpNote.hidden = false;
    } else {
      el.accountsExpNote.textContent = '';
      el.accountsExpNote.hidden = true;
    }

    if (!available && reason) {
      el.accountsExpReason.textContent = reason;
      el.accountsExpReason.hidden = false;
    } else {
      el.accountsExpReason.textContent = '';
      el.accountsExpReason.hidden = true;
    }
  }

  function renderHomeIdentityBanner(accounts) {
    if (!el.homeIdentityBanner) {
      return;
    }
    var activeItem = findCurrentAccount(accounts);
    var identity = normalizeAccountIdentity(activeItem);
    if (!identity || (identity.state !== 'changed' && identity.state !== 'duplicate')) {
      el.homeIdentityBanner.hidden = true;
      el.homeIdentityBanner.classList.remove('is-bad');
      el.homeIdentityBanner.title = '';
      el.homeIdentityText.textContent = '';
      return;
    }
    var msg = identity.state === 'changed'
      ? '这个资料里登录的 Claude 账号和之前绑定的不同。'
      : '同一个 Claude 账号登录在两个资料里，会从两个出口出现。';
    el.homeIdentityBanner.classList.toggle('is-bad', identity.state === 'duplicate');
    el.homeIdentityText.textContent = msg;
    el.homeIdentityBanner.title = msg;
    el.homeIdentityBanner.hidden = false;
  }

  function renderAccounts(view) {
    var accounts = hasAccountsData(view) ? view.accounts : null;
    if (!accounts) {
      state.prepareSwitchId = null;
      state.prepareSwitchItem = null;
      el.navAccounts.hidden = true;
      el.homeRecoveringBanner.hidden = true;
      el.homeRecoveryFailedBanner.hidden = true;
      el.homeMismatchCard.hidden = true;
      el.homeSwitchingBanner.hidden = true;
      renderHomeIdentityBanner(null);
      el.accountsRecoveringBanner.hidden = true;
      el.accountsRecoveryFailedCard.hidden = true;
      el.accountsMismatchCard.hidden = true;
      renderLastError(null, null);
      renderStandaloneKyc(view, null, false);
      if (state.page === 'accounts') {
        setPage('home');
      }
      return;
    }

    el.navAccounts.hidden = false;
    if (state.pendingAccountsPage) {
      state.pendingAccountsPage = false;
      setPage('accounts');
    }
    var bannerKind = resolveAccountBannerKind(view, accounts);
    var switching = bannerKind === 'switching' ? accounts.switching : null;
    var showRecoveryFailed = bannerKind === 'recoveryFailed';
    var showRecovering = bannerKind === 'recovering';
    var showMismatch = bannerKind === 'mismatch';
    var mismatchMsg = textOf(accounts.consistencyMessage) || '当前账号与实际线路或程序规则不一致';
    if (switching || accounts.recovering === true) {
      state.prepareSwitchId = null;
      state.prepareSwitchItem = null;
    }
    var locked = !!state.busy || accounts.recovering === true || !!switching;

    el.homeSwitchingBanner.hidden = !switching;
    if (switching) {
      var bannerMain = isRollbackSwitching(switching) ? '正在回到原来的账号…' : '正在切换账号…';
      var bannerHint = textOf(switching.hint).trim();
      var bannerFull = bannerHint ? (bannerMain + ' · ' + bannerHint) : bannerMain;
      setBannerText(el.homeSwitchingBanner, bannerFull);
      el.homeSwitchingBanner.title = bannerHint ? bannerFull : '';
    } else {
      el.homeSwitchingBanner.title = '';
    }
    el.homeRecoveryFailedBanner.hidden = !showRecoveryFailed;
      var browserMissing = showRecoveryFailed && accounts.lastError
        && (accounts.lastError.code === 'browser-missing'
          || textOf(accounts.lastError.message).indexOf('未找到专用浏览器程序') >= 0);
      var recoveryText = browserMissing
        ? '未找到专用浏览器程序，请修复，修复后点重试恢复'
        : '上次账号切换没能自动恢复，Claude 暂时不会联网。';
      if (showRecoveryFailed && accounts.lastError && textOf(accounts.lastError.message)) {
        recoveryText = textOf(accounts.lastError.message);
      }
      var recoveryNeedsAdmin = showRecoveryFailed && accounts.recoveryNeedsAdmin === true;
      el.accountsRetryRecovery.textContent = recoveryNeedsAdmin ? '重试恢复（需要管理员确认）' : '重试恢复';
      if (recoveryNeedsAdmin) recoveryText = recoveryText.replace(/[。.]?\s*$/, '。') + '会先补回防火墙和 DNS 规则。';
      el.homeRecoveryFailedBanner.querySelector('p').textContent = recoveryText;
      el.accountsRecoveryFailedCard.querySelector('p').textContent = recoveryText;
      [el.homeRecoveryFailedBanner, el.accountsRecoveryFailedCard].forEach(function (container) {
        var button = container.querySelector('.browser-repair');
        if (!button) {
          button = make('button', 'btn small browser-repair', '修复专用浏览器');
          button.type = 'button';
          button.addEventListener('click', function () { send('menu', { action: 'reinstallBrowser' }); });
          (container.querySelector('.account-alert-actions') || container).appendChild(button);
        }
        button.hidden = !browserMissing;
        button.disabled = !!state.busy;
      });
    el.homeRecoveringBanner.hidden = !showRecovering;
    el.homeMismatchCard.hidden = !showMismatch;
    el.homeMismatchText.textContent = showMismatch ? mismatchMsg : '';
    el.homeResyncBtn.disabled = locked;

    el.accountsRecoveringBanner.hidden = !showRecovering;
    el.accountsRecoveryFailedCard.hidden = !showRecoveryFailed;
    if (switching || showRecovering || showRecoveryFailed) {
      setAccountsNotice('');
    }
    el.accountsRetryRecovery.disabled = !!state.busy || showRecovering || !!switching;
    el.accountsMismatchCard.hidden = !showMismatch;
    el.accountsMismatchText.textContent = showMismatch ? mismatchMsg : '';
    el.accountsResyncBtn.disabled = locked;

    renderSwitchingCard(accounts, switching);

    if (accounts.available === false) {
      state.prepareSwitchId = null;
      state.prepareSwitchItem = null;
      renderHomeIdentityBanner(null);
      el.accountsUnavailable.hidden = false;
      el.accountsUnavailableReason.textContent = textOf(accounts.reason) || '当前模式不可用';
      el.accountsEnable.hidden = true;
      el.accountsWorkspace.hidden = true;
      renderLastError(null, switching);
      renderStandaloneKyc(view, accounts, locked);
      return;
    }

    el.accountsUnavailable.hidden = true;
    if (accounts.enabled !== true) {
      state.prepareSwitchId = null;
      state.prepareSwitchItem = null;
      renderHomeIdentityBanner(null);
      el.accountsEnable.hidden = false;
      el.accountsWorkspace.hidden = true;
      el.accountsEnableName.disabled = locked;
      el.accountsEnableBtn.disabled = locked;
      renderLastError(null, switching);
      renderStandaloneKyc(view, accounts, locked);
      return;
    }

    renderHomeIdentityBanner(accounts);

    el.accountsEnable.hidden = true;
    el.accountsWorkspace.hidden = false;
    renderLastError(accounts, switching);
    renderStandaloneKyc(view, accounts, locked);

    var activeId = textOf(accounts.active);
    if (state.kycActiveId !== activeId) {
      state.kycActiveId = activeId;
      state.kycOpen = false;
      state.kycManualOpen = false;
    }

    var items = Array.isArray(accounts.items) ? accounts.items : [];
    if (state.accountEdit && !findAccount(items, state.accountEdit.id)) {
      state.accountEdit = null;
      state.editInlineRefs = null;
    }
    if (state.accountMenuId && !findAccount(items, state.accountMenuId)) {
      state.accountMenuId = null;
    }

    var preparingSwitch = !!state.prepareSwitchId;
    var prevId = textOf(accounts.previous);
    var prevItem = prevId ? findAccount(items, prevId) : null;
    if (prevId && prevItem) {
      var prevValid = prevItem.lineValid !== false;
      var prevIdentity = normalizeAccountIdentity(prevItem);
      var prevIdentityBlocked = !!(prevIdentity && (prevIdentity.state === 'changed' || prevIdentity.state === 'duplicate'));
      el.accountsBackBtn.hidden = false;
      el.accountsBackBtn.textContent = '回到上一个账号（' + textOf(prevItem.name) + '）';
      el.accountsBackBtn.disabled = locked || preparingSwitch || !prevValid || prevIdentityBlocked;
      if (!prevValid) {
        el.accountsBackBtn.title = '上一个账号的线路已失效，请先修改线路';
      } else if (prevIdentity && prevIdentity.state === 'changed') {
        el.accountsBackBtn.title = '上一个账号登录的 Claude 账号和之前绑定的不同，请先确认或重新登录';
      } else if (prevIdentity && prevIdentity.state === 'duplicate') {
        el.accountsBackBtn.title = '上一个账号与另一个资料登录的是同一个 Claude 账号，请先在其中一个资料里退出';
      } else {
        el.accountsBackBtn.title = '';
      }
    } else if (prevId) {
      el.accountsBackBtn.hidden = false;
      el.accountsBackBtn.textContent = '回到上一个账号';
      el.accountsBackBtn.disabled = locked || preparingSwitch;
      el.accountsBackBtn.title = '';
    } else {
      el.accountsBackBtn.hidden = true;
    }

    el.accountsAddToggle.disabled = locked;
    el.accountsDisable.disabled = locked;
    el.accountsAddName.disabled = locked;
    el.accountsAddLineInput.disabled = locked;
    el.accountsAddCancel.disabled = locked;
    syncAddLineControl(accounts, false);

    renderAccountsList(accounts, locked);
    renderDesktopSwapCard(accounts, locked);
  }

  function handleReply(reply) {
    if (!reply || typeof reply !== 'object') {
      return;
    }

    if (state.hostSubmitting) {
      var doneHost = state.hostSubmitting;
      state.hostSubmitting = null;
      if (reply.ok === true) {
        delete state.hostDrafts[doneHost];
      }
      if (textOf(reply.message)) {
        showToast(textOf(reply.message));
      }
      if (state.view) {
        renderNewHostsModal(state.view);
      }
      return; // a host-route reply must not fall through into the account-form handlers below
    }

    /* 批量测线路的回执：后端字段是 lines，每项为 { name, test: {...} }。 */
    var batchLines = Array.isArray(reply.lines) ? reply.lines : null;
    var isLineTestReply = !!state.lineTestPending && (
      Object.prototype.hasOwnProperty.call(reply, 'latencyMs')
      || Object.prototype.hasOwnProperty.call(reply, 'country')
      || Object.prototype.hasOwnProperty.call(reply, 'asn')
      || Object.prototype.hasOwnProperty.call(reply, 'error')
      || !!batchLines
      || (!state.pendingSharedAccount && !state.pendingFormClose)
    );
    if (isLineTestReply) {
      var pendingTestInfo = state.lineTestPending;
      state.lineTestPending = null;
      if (typeof pendingTestInfo === 'string') {
        var testResult = normalizeLineTest({
          ok: reply.ok === true,
          latencyMs: reply.latencyMs,
          country: reply.country,
          countryName: reply.countryName,
          asn: reply.asn,
          org: reply.org,
          error: textOf(reply.error).trim() || (reply.ok === true ? null : (textOf(reply.message).trim() || '不通'))
        });
        state.lineTestReplyOverrides[pendingTestInfo] = testResult;
      } else if (pendingTestInfo && batchLines) {
        batchLines.forEach(function (item) {
          if (!item || typeof item !== 'object') {
            return;
          }
          var lineName = textOf(item.name).trim();
          var lineTest = normalizeLineTest(item.test);
          if (lineName && lineTest) {
            state.lineTestReplyOverrides[lineName] = lineTest;
          }
        });
      }
      if (reply.ok === false && !batchLines) {
        var testErrMsg = textOf(reply.message).trim() || textOf(reply.error).trim();
        if (testErrMsg) {
          if (state.accountEdit && state.accountEdit.mode === 'line') {
            state.accountEdit.error = testErrMsg;
            if (state.editInlineRefs && state.editInlineRefs.accountId === state.accountEdit.id) {
              state.editInlineRefs.errEl.textContent = testErrMsg;
              state.editInlineRefs.errEl.hidden = false;
            }
          } else if (state.accountAddOpen) {
            el.accountsAddError.textContent = testErrMsg;
            el.accountsAddError.hidden = false;
          } else {
            setAccountsNotice(testErrMsg);
          }
        }
      }
      refreshOpenLinePickers();
      return;
    }

    var isPrepareSwitchReply = !!state.prepareSwitchId && (
      Object.prototype.hasOwnProperty.call(reply, 'timeZone')
      || (!state.pendingSharedAccount && !state.pendingFormClose)
    );
    if (isPrepareSwitchReply) {
      var prepId = state.prepareSwitchId;
      var prepFallbackItem = state.prepareSwitchItem;
      state.prepareSwitchId = null;
      state.prepareSwitchItem = null;
      var accountsData = hasAccountsData(state.view) ? state.view.accounts : null;
      var liveItems = accountsData && Array.isArray(accountsData.items) ? accountsData.items : [];
      var prepItem = findAccount(liveItems, prepId) || prepFallbackItem;

      if (reply.ok === false) {
        state.accountsListSig = '';
        if (state.view) {
          renderAccounts(state.view);
        }
        setAccountsNotice(textOf(reply.message) || '检查线路时区失败');
        return;
      }

      var replyTz = reply.timeZone && typeof reply.timeZone === 'object' ? reply.timeZone : null;
      if (replyTz && prepItem) {
        prepItem.timeZone = replyTz;
      }
      state.accountsListSig = '';
      if (state.view) {
        renderAccounts(state.view);
      }
      if (!replyTz && textOf(reply.message)) {
        setAccountsNotice(textOf(reply.message));
        state.preserveNoticeOnce = true;
      }
      proceedSwitchAccount(prepId, prepItem, replyTz);
      return;
    }

    if (reply.ok === true) {
      var closeMode = state.pendingFormClose;
      state.pendingSharedAccount = null;
      state.pendingFormClose = null;
      if (state.preserveNoticeOnce) {
        state.preserveNoticeOnce = false;
      } else {
        setAccountsNotice('');
      }
      if (closeMode === 'add' && state.accountAddOpen) {
        setAddFormOpen(false);
      } else if (closeMode === 'edit' && state.accountEdit) {
        state.accountEdit = null;
        state.editInlineRefs = null;
        state.accountsListSig = '';
        state.accountsListBaseSig = '';
        if (state.view) {
          renderAccounts(state.view);
        }
      }
      return;
    }

    if (reply.ok === false) {
      if (reply.code === 'needLineTest') {
        var pendingTest = state.pendingSharedAccount;
        var closeTest = state.pendingFormClose;
        state.pendingSharedAccount = null;
        state.pendingFormClose = null;
        var untested = Array.isArray(reply.untested)
          ? reply.untested.map(function (x) { return textOf(x).trim(); }).filter(Boolean)
          : [];
        var needMsg = textOf(reply.message) || '请先测试标注的线路';
        if ((pendingTest && pendingTest.isAddForm) || closeTest === 'add' || (state.accountAddOpen && !state.accountEdit)) {
          state.addUntestedLines = untested;
          refreshOpenLinePickers();
          el.accountsAddError.textContent = needMsg;
          el.accountsAddError.hidden = false;
          if (state.addLinePicker) {
            focusIfPossible(state.addLinePicker.testBtn);
          }
        } else if (state.accountEdit && state.accountEdit.mode === 'line') {
          state.accountEdit.untestedLines = untested;
          state.accountEdit.error = needMsg;
          refreshOpenLinePickers();
          if (state.editInlineRefs && state.editInlineRefs.accountId === state.accountEdit.id) {
            state.editInlineRefs.errEl.textContent = needMsg;
            state.editInlineRefs.errEl.hidden = false;
            focusIfPossible(state.editInlineRefs.picker.testBtn);
          }
        } else {
          setAccountsNotice(needMsg);
        }
        return;
      }

      var sharedList = Array.isArray(reply.sharedWith)
        ? reply.sharedWith.filter(function (x) { return typeof x === 'string' && x; })
        : (textOf(reply.sharedWith) ? [textOf(reply.sharedWith)] : []);
      var needsShared = reply.code === 'sharedExitConfirm'
        || reply.code === 'shared_exit'
        || reply.code === 'needAckShared'
        || reply.needsConfirm === true
        || reply.needSharedConfirm === true
        || sharedList.length > 0;

      if (needsShared && state.pendingSharedAccount && state.confirmMode !== 'backend') {
        var pending = state.pendingSharedAccount;
        var sharedName = sharedList.length > 0
          ? sharedList.join('、')
          : (textOf(reply.accountName) || textOf(reply.name) || '其他账号');
        var retryArgs = {};
        Object.keys(pending.args).forEach(function (k) {
          retryArgs[k] = pending.args[k];
        });
        retryArgs.ackShared = 'true';
        state.pendingSharedAccount = null;
        openConfirm({
          title: '确认共用出口？',
          text: '所选线路和「' + sharedName + '」用的是同一个出口，Claude 可能把两个账号关联起来。仍然共用吗？',
          okText: '仍然共用',
          command: { kind: pending.kind, args: retryArgs },
          onCancel: function () {
            state.pendingFormClose = null;
          }
        });
        return;
      }

      state.pendingSharedAccount = null;
      state.pendingFormClose = null;
      if (textOf(reply.message)) {
        setAccountsNotice(textOf(reply.message));
        // The accounts notice is invisible on other pages; a refused command (busy, stale view)
        // otherwise looked like a dead click (0.19.15 VM).
        if (state.page !== 'accounts') {
          showToast(textOf(reply.message));
        }
      }
    }
  }

  var toastTimer = null;
  function showToast(message) {
    var node = document.getElementById('aeg-toast');
    if (!node) {
      node = document.createElement('div');
      node.id = 'aeg-toast';
      node.className = 'aeg-toast';
      node.setAttribute('role', 'status');
      document.body.appendChild(node);
    }
    node.textContent = message;
    node.hidden = false;
    if (toastTimer) {
      window.clearTimeout(toastTimer);
    }
    toastTimer = window.setTimeout(function () { node.hidden = true; }, 5000);
  }

  /* ---------- 日志 ---------- */

  /* ---------- 忙碌状态 ---------- */

  function renderBusy(view) {
    var busy = typeof view.busy === 'string' && view.busy ? view.busy : '';
    state.busy = busy || null;

    var suppressBusyBanner = hasAccountsData(view)
      && isRecoveringBusy(busy)
      && resolveAccountBannerKind(view, view.accounts) !== 'none';
    el.busy.hidden = !busy || suppressBusyBanner;
    el.busyText.textContent = suppressBusyBanner ? '' : busy;

    el.recheck.disabled = !!busy;
    el.switchLine.disabled = !!busy;
    el.navMore.disabled = !!busy;
    el.more.disabled = !!busy;
    el.monitor.disabled = !!busy;
    el.disconnect.disabled = !!busy;
    el.repair.disabled = el.repair.disabled || !!busy;
    el.desktopUpdateBtn.disabled = el.desktopUpdateBtn.disabled || !!busy;
    el.tzAccept.disabled = !!busy;
    el.tzDecline.disabled = !!busy;
    el.tzMode.disabled = !!busy;
    /* 确认常常发生在操作进行中：busy 时确认层仍要能显示和操作。 */
    el.confirmOk.disabled = false;
    el.confirmCancel.disabled = false;

    if (state.menuBuilt) {
      Array.prototype.forEach.call(el.menu.querySelectorAll('.menu-item'), function (item) {
        item.disabled = !!busy;
      });
    }
    if (busy) {
      closeMenu(false);
    }
  }

  function render(view) {
    if (!view || typeof view !== 'object') {
      return;
    }
    state.view = view;
    state.busy = typeof view.busy === 'string' && view.busy ? view.busy : null;
    if (view.accounts && Array.isArray(view.accounts.lines)) {
      view.accounts.lines.forEach(function (item) {
        if (item && item.name && item.test && typeof item.test === 'object') {
          delete state.lineTestReplyOverrides[item.name];
        }
      });
    }

    renderHero(view);
    renderStatus(view);
    renderDesktopUpdate(view);
    renderTimeZone(view);
    renderBrowsingHint(view);
    renderEntries(view);
    renderIssues(view);
    renderTools(view);
    renderToolPicker(view);
    renderLineSourcePicker(view);
    updateLog(view.log, false);
    renderBusy(view);
    renderAccounts(view);
    renderWatchdogAndAdvice(view);
    renderDiagnostics(view);
    renderSettings(view);
    renderNewHostsModal(view, true);
    syncSharedBanners();

    var versionText = textOf(view.version) ? 'v' + textOf(view.version) : '';
    el.version.textContent = versionText;
    el.aboutVersion.textContent = versionText;
  }

  /* ---------- 用量页 ---------- */

  function safeNonNeg(value) {
    return typeof value === 'number' && isFinite(value) && value > 0 ? value : 0;
  }

  function formatBytes(value) {
    var n = safeNonNeg(value);
    if (n < 1024) {
      return Math.round(n) + ' B';
    }
    var kb = n / 1024;
    if (kb < 1024) {
      return kb.toFixed(1) + ' KB';
    }
    var mb = kb / 1024;
    if (mb < 1024) {
      return mb.toFixed(1) + ' MB';
    }
    return (mb / 1024).toFixed(1) + ' GB';
  }

  function formatCount(value) {
    var n = Math.round(safeNonNeg(value));
    return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  }

  // '' when there is no price (null / not a number): callers decide what to show instead.
  function formatUsd(value) {
    if (typeof value !== 'number' || !isFinite(value) || value < 0) {
      return '';
    }
    if (value > 0 && value < 0.01) {
      return '不到 US$0.01';
    }
    return 'US$' + value.toFixed(2).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  }

  function formatTokens(value) {
    var n = safeNonNeg(value);
    if (n >= 10000) {
      return (n / 10000).toFixed(1) + ' 万';
    }
    return formatCount(n);
  }

  function formatMonthDay(dateStr) {
    var s = textOf(dateStr).trim();
    var match = /^(\d{4})-(\d{2})-(\d{2})/.exec(s);
    if (match) {
      return match[2] + '-' + match[3];
    }
    return s || '—';
  }

  function usageBarWidthClass(value, max) {
    var v = safeNonNeg(value);
    var m = safeNonNeg(max);
    if (m <= 0 || v <= 0) {
      return 'usage-bar-w0';
    }
    var step = Math.round((v / m) * 20);
    if (step < 1) {
      step = 1;
    }
    if (step > 20) {
      step = 20;
    }
    return 'usage-bar-w' + step;
  }

  function findTrafficGroup(groups, id) {
    if (!Array.isArray(groups)) {
      return null;
    }
    var i;
    for (i = 0; i < groups.length; i += 1) {
      if (groups[i] && groups[i].id === id) {
        return groups[i];
      }
    }
    return null;
  }

  function appendUsageBarSection(parent, title, items, maxVal, labelKey, emptyFallback) {
    var valid = (Array.isArray(items) ? items : []).filter(function (item) {
      return item && typeof item === 'object';
    });
    if (valid.length === 0) {
      return false;
    }
    var block = make('div', 'usage-subblock');
    block.appendChild(make('h4', 'usage-subtitle', title));
    var list = make('ul', 'usage-bar-list');
    valid.forEach(function (item) {
      var total = safeNonNeg(item.upload) + safeNonNeg(item.download);
      var row = make('li', 'usage-bar-row');
      var label = textOf(item[labelKey]).trim() || emptyFallback;
      var nameEl = make('span', 'usage-row-name', label);
      nameEl.title = label;
      row.appendChild(nameEl);

      var track = make('span', 'usage-bar-track');
      track.setAttribute('aria-hidden', 'true');
      track.appendChild(make('span', 'usage-bar-fill ' + usageBarWidthClass(total, maxVal)));
      row.appendChild(track);

      row.appendChild(make('span', 'usage-row-val', formatBytes(total)));
      list.appendChild(row);
    });
    block.appendChild(list);
    parent.appendChild(block);
    return true;
  }

  function appendUsageKvSection(parent, title, items, labelKey, monoLabel, emptyFallback) {
    var valid = (Array.isArray(items) ? items : []).filter(function (item) {
      return item && typeof item === 'object';
    });
    if (valid.length === 0) {
      return false;
    }
    var block = make('div', 'usage-subblock');
    block.appendChild(make('h4', 'usage-subtitle', title));
    var list = make('ul', 'usage-kv-list');
    valid.forEach(function (item) {
      var total = safeNonNeg(item.upload) + safeNonNeg(item.download);
      var row = make('li', 'usage-kv-row');
      var label = textOf(item[labelKey]).trim() || emptyFallback;
      var nameEl = make('span', monoLabel ? 'usage-row-name usage-mono' : 'usage-row-name', label);
      nameEl.title = label;
      row.appendChild(nameEl);
      row.appendChild(make('span', 'usage-row-val', formatBytes(total)));
      list.appendChild(row);
    });
    block.appendChild(list);
    parent.appendChild(block);
    return true;
  }

  function renderUsageTraffic(usage) {
    if (!el.usageTrafficUnavailable || !el.usageClaudeCard || !el.usageOtherCard) {
      return;
    }
    var traffic = usage && usage.traffic && typeof usage.traffic === 'object' ? usage.traffic : null;
    if (!traffic || traffic.available !== true) {
      el.usageTrafficUnavailable.hidden = false;
      el.usageTrafficUnavailableText.textContent = textOf(traffic && traffic.note).trim() || '正在统计…';
      el.usageClaudeCard.hidden = true;
      el.usageOtherCard.hidden = true;
      return;
    }

    el.usageTrafficUnavailable.hidden = true;
    el.usageClaudeCard.hidden = false;

    var groups = Array.isArray(traffic.groups) ? traffic.groups : [];
    var claudeGroup = findTrafficGroup(groups, 'claude');
    clear(el.usageClaudeBody);

    var claudeUp = safeNonNeg(claudeGroup && claudeGroup.upload);
    var claudeDown = safeNonNeg(claudeGroup && claudeGroup.download);
    var claudeTotal = claudeUp + claudeDown;
    var trafficDays = (Array.isArray(traffic.days) ? traffic.days : []).filter(function (d) {
      return d && typeof d === 'object';
    });
    var activeRange = (usage && (usage.range === '30d' || usage.range === '7d' || usage.range === 'today'))
      ? usage.range : normalizeUsageRange(state.usageRange);

    if (!claudeGroup || claudeTotal <= 0) {
      el.usageClaudeBody.appendChild(make('p', 'usage-empty-text', '这段时间 Claude 没有联网'));
    } else {
      var heroRow = make('div', 'usage-big-row');
      heroRow.appendChild(make('div', 'usage-big-num', formatBytes(claudeTotal)));
      var recorded = safeNonNeg(traffic.recordedDays);
      var subText = '上传 ' + formatBytes(claudeUp) + ' · 下载 ' + formatBytes(claudeDown);
      if ((activeRange === '7d' || activeRange === '30d') && recorded > 0) {
        subText += ' · 已记录 ' + recorded + ' 天';
      }
      heroRow.appendChild(make('div', 'usage-big-sub', subText));
      el.usageClaudeBody.appendChild(heroRow);

      if ((activeRange === '7d' || activeRange === '30d') && trafficDays.length > 0) {
        appendUsageDailyVChart(el.usageClaudeBody, 'Claude 每日流量走势', trafficDays, function (d) {
          return safeNonNeg(d.claudeUpload) + safeNonNeg(d.claudeDownload);
        }, formatBytes, function (d, val) {
          var allVal = safeNonNeg(d.totalUpload) + safeNonNeg(d.totalDownload);
          return textOf(d.date) + ' · Claude ' + formatBytes(val) + '（上传 ' + formatBytes(d.claudeUpload) + ' / 下载 ' + formatBytes(d.claudeDownload) + '）· 全部 ' + formatBytes(allVal);
        }, true);
      }

      var claudeApps = Array.isArray(claudeGroup.apps) ? claudeGroup.apps.slice(0, 8) : [];
      appendUsageBarSection(el.usageClaudeBody, '按程序', claudeApps, claudeTotal, 'name', '未知程序');

      var claudeHosts = Array.isArray(claudeGroup.hosts) ? claudeGroup.hosts.slice(0, 10) : [];
      appendUsageKvSection(el.usageClaudeBody, '去了哪些网址', claudeHosts, 'host', true, '未知网址');

      var claudeExits = (Array.isArray(claudeGroup.exits) ? claudeGroup.exits : []).filter(function (ex) {
        return ex && typeof ex === 'object' && textOf(ex.name).trim();
      });
      if (claudeExits.length === 1) {
        var exitBlock = make('div', 'usage-subblock');
        exitBlock.appendChild(make('h4', 'usage-subtitle', '经过的线路'));
        exitBlock.appendChild(make('p', 'usage-single-exit', '全部经由 ' + textOf(claudeExits[0].name).trim()));
        el.usageClaudeBody.appendChild(exitBlock);
      } else if (claudeExits.length > 1) {
        appendUsageKvSection(el.usageClaudeBody, '经过的线路', claudeExits, 'name', false, '未知线路');
      }
    }

    var note = textOf(traffic.note).trim();
    if (note) {
      el.usageTrafficNote.textContent = note;
      el.usageTrafficNote.hidden = false;
    } else {
      el.usageTrafficNote.textContent = '';
      el.usageTrafficNote.hidden = true;
    }

    clear(el.usageOtherBody);
    var otherIds = ['tools', 'other'];
    var otherVisibleCount = 0;
    otherIds.forEach(function (gid) {
      var grp = findTrafficGroup(groups, gid);
      if (!grp) {
        return;
      }
      var grpTotal = safeNonNeg(grp.upload) + safeNonNeg(grp.download);
      if (grpTotal <= 0) {
        return;
      }
      otherVisibleCount += 1;
      var details = document.createElement('details');
      details.className = 'usage-other-group';
      details.open = !!state.usageOpenGroups[gid];
      details.addEventListener('toggle', function () {
        state.usageOpenGroups[gid] = details.open;
      });

      var summary = document.createElement('summary');
      summary.className = 'usage-other-summary';
      var defaultTitle = gid === 'tools' ? '开发工具' : '其他应用';
      summary.appendChild(make('span', 'usage-other-title', textOf(grp.title).trim() || defaultTitle));
      summary.appendChild(make('span', 'usage-other-total', formatBytes(grpTotal)));
      details.appendChild(summary);

      var detailBody = make('div', 'usage-other-detail');
      var grpApps = Array.isArray(grp.apps) ? grp.apps.slice(0, 8) : [];
      var grpHosts = Array.isArray(grp.hosts) ? grp.hosts.slice(0, 10) : [];
      var hasApps = appendUsageBarSection(detailBody, '按程序', grpApps, grpTotal, 'name', '未知程序');
      var hasHosts = appendUsageKvSection(detailBody, '去了哪些网址', grpHosts, 'host', true, '未知网址');
      if (!hasApps && !hasHosts) {
        detailBody.appendChild(make('p', 'usage-empty-text', '暂无明细'));
      }
      details.appendChild(detailBody);
      el.usageOtherBody.appendChild(details);
    });

    el.usageOtherCard.hidden = otherVisibleCount === 0;
  }

  function usageColHeightClass(val, maxVal) {
    var v = safeNonNeg(val);
    var m = safeNonNeg(maxVal);
    if (v <= 0 || m <= 0) {
      return 'usage-col-h0';
    }
    var bucket = Math.round((v / m) * 20);
    if (bucket < 1) {
      bucket = 1;
    }
    if (bucket > 20) {
      bucket = 20;
    }
    return 'usage-col-h' + bucket;
  }

  function appendUsageDailyVChart(parent, title, days, valueOf, formatVal, tooltipOf, isTraffic, extraHeaderNode) {
    var maxVal = 0;
    var sumVal = 0;
    var peakDay = '';
    var nonZeroDays = 0;
    days.forEach(function (d) {
      var v = safeNonNeg(valueOf(d));
      sumVal += v;
      if (v > 0) {
        nonZeroDays += 1;
      }
      if (v > maxVal) {
        maxVal = v;
        peakDay = textOf(d.date);
      }
    });

    var block = make('div', 'usage-subblock');
    var head = make('div', 'usage-chart-head');
    head.appendChild(make('h4', 'usage-subtitle', title));
    if (extraHeaderNode) {
      head.appendChild(extraHeaderNode);
    }
    block.appendChild(head);

    var avgVal = days.length > 0 ? (sumVal / days.length) : 0;
    var metaText = '日均 ' + formatVal(avgVal) + (peakDay && maxVal > 0 ? (' · 峰值 ' + formatVal(maxVal) + '（' + formatMonthDay(peakDay) + '）') : '') + ' · 活跃 ' + nonZeroDays + '/' + days.length + ' 天';
    block.appendChild(make('p', 'usage-chart-meta', metaText));

    var dense = days.length > 10;
    var chart = make('div', dense ? 'usage-vchart is-dense' : 'usage-vchart');
    days.forEach(function (d, idx) {
      var v = safeNonNeg(valueOf(d));
      var col = make('div', 'usage-vcol');
      col.title = tooltipOf(d, v);

      var barWrap = make('div', 'usage-vbar-wrap');
      var barClass = 'usage-vbar ' + usageColHeightClass(v, maxVal) + (v <= 0 ? ' is-zero' : '') + (isTraffic ? ' is-traffic' : '');
      barWrap.appendChild(make('span', barClass));
      col.appendChild(barWrap);

      var showLabel = !dense || idx === 0 || idx === days.length - 1 || (idx % 5 === 0 && (days.length - 1 - idx) >= 3);
      col.appendChild(make('span', 'usage-vlabel', showLabel ? formatMonthDay(d.date) : ''));
      chart.appendChild(col);
    });
    block.appendChild(chart);
    parent.appendChild(block);
    return block;
  }

  function renderUsageTokens(usage) {
    if (!el.usageTokensBody) {
      return;
    }
    clear(el.usageTokensBody);

    if (!usage) {
      el.usageTokensBody.appendChild(make('p', 'usage-empty-text', '正在读取…'));
      return;
    }

    var tokens = usage.tokens && typeof usage.tokens === 'object' ? usage.tokens : null;
    var activeRange = (usage.range === '30d' || usage.range === '7d' || usage.range === 'today') ? usage.range : normalizeUsageRange(state.usageRange);
    var insightsFormat = { tokens: formatTokens, count: formatCount, usd: formatUsd };
    if (!tokens || tokens.available !== true) {
      var reason = textOf(tokens && tokens.reason).trim() || '这台电脑上还没有 Claude Code 的使用记录';
      el.usageTokensBody.appendChild(make('p', 'usage-empty-text', reason));
      if (tokens) window.AegUsageInsights(el.usageTokensBody, tokens, insightsFormat, activeRange);
      appendUsageClaudeLink();
      return;
    }

    var totals = tokens.totals && typeof tokens.totals === 'object' ? tokens.totals : {};
    var costText = formatUsd(totals.cost);
    var msgCount = safeNonNeg(totals.messages);
    if (costText || msgCount > 0) {
      var summaryBanner = make('div', 'usage-summary-banner');
      var costHero = make('div', 'usage-cost-hero');
      if (costText) {
        costHero.appendChild(make('span', 'usage-cost-num', costText));
        costHero.appendChild(make('span', 'usage-cost-label', '按 API 价估算' + (totals.costComplete === false ? '（含未定价模型）' : '')));
      } else {
        costHero.appendChild(make('span', 'usage-cost-label', '按 API 价估算：暂无公开价目'));
      }
      summaryBanner.appendChild(costHero);
      summaryBanner.appendChild(make('span', 'usage-msg-count', '共 ' + formatCount(msgCount) + ' 次回复'));
      el.usageTokensBody.appendChild(summaryBanner);
    }

    var grid = make('div', 'usage-stat-grid');
    [
      ['输入', totals.input],
      ['输出', totals.output],
      ['缓存写入', totals.cacheCreate],
      ['缓存读取', totals.cacheRead]
    ].forEach(function (pair) {
      var cell = make('div', 'usage-stat-cell');
      cell.appendChild(make('div', 'usage-stat-label', pair[0]));
      cell.appendChild(make('div', 'usage-stat-val', formatTokens(pair[1])));
      grid.appendChild(cell);
    });
    el.usageTokensBody.appendChild(grid);

    var asOf = textOf(tokens.pricingAsOf).trim();
    el.usageTokensBody.appendChild(make('p', 'usage-token-tip',
      '缓存读取越多，重复内容花的额度越少。费用按 Anthropic 官方 API 价目表' + (asOf ? '（' + asOf + '）' : '') + '逐条估算，仅供参考；订阅套餐不按此金额收费。'));

    window.AegUsageInsights(el.usageTokensBody, tokens, insightsFormat, activeRange);


    var models = (Array.isArray(tokens.models) ? tokens.models : []).filter(function (m) {
      return m && typeof m === 'object';
    });
    if (models.length > 0) {
      var modelBlock = make('div', 'usage-subblock');
      modelBlock.appendChild(make('h4', 'usage-subtitle', '按模型'));
      var tableWrap = make('div', 'usage-table-wrap');
      var table = document.createElement('table');
      table.className = 'usage-table';

      var thead = document.createElement('thead');
      var headRow = document.createElement('tr');
      ['模型', '输入', '输出', '缓存写入', '缓存读取', '次数', '按 API 价'].forEach(function (col) {
        var th = document.createElement('th');
        th.scope = 'col';
        th.textContent = col;
        headRow.appendChild(th);
      });
      thead.appendChild(headRow);
      table.appendChild(thead);

      var tbody = document.createElement('tbody');
      models.forEach(function (m) {
        var tr = document.createElement('tr');
        var tdName = make('td', 'usage-mono', textOf(m.model).trim() || '未知');
        tr.appendChild(tdName);
        tr.appendChild(make('td', '', formatTokens(m.input)));
        tr.appendChild(make('td', '', formatTokens(m.output)));
        tr.appendChild(make('td', '', formatTokens(m.cacheCreate)));
        tr.appendChild(make('td', '', formatTokens(m.cacheRead)));
        tr.appendChild(make('td', '', formatCount(m.messages)));
        tr.appendChild(make('td', '', formatUsd(m.cost) || '无价目'));
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      tableWrap.appendChild(table);
      modelBlock.appendChild(tableWrap);
      el.usageTokensBody.appendChild(modelBlock);
    }

    var days = (Array.isArray(tokens.days) ? tokens.days : []).filter(function (d) {
      return d && typeof d === 'object';
    });
    if ((activeRange === '7d' || activeRange === '30d') && days.length > 0) {
      var metric = state.usageMetric === 'io' || state.usageMetric === 'cost' ? state.usageMetric : 'all';
      var metricTabs = make('div', 'usage-metric-tabs');
      [
        ['all', '总 Token（含缓存）'],
        ['io', '输入 + 输出'],
        ['cost', '估算费用']
      ].forEach(function (opt) {
        var b = make('button', 'usage-metric-btn' + (metric === opt[0] ? ' is-active' : ''), opt[1]);
        b.type = 'button';
        b.addEventListener('click', function () {
          state.usageMetric = opt[0];
          renderUsageTokens(state.usageData);
        });
        metricTabs.appendChild(b);
      });

      var dayVal = function (d) {
        if (metric === 'cost') {
          return safeNonNeg(d.cost);
        }
        if (metric === 'io') {
          return safeNonNeg(d.input) + safeNonNeg(d.output);
        }
        return safeNonNeg(d.input) + safeNonNeg(d.output) + safeNonNeg(d.cacheCreate) + safeNonNeg(d.cacheRead);
      };
      var dayFmt = function (v) {
        if (metric === 'cost') {
          return formatUsd(v) || 'US$0.00';
        }
        return formatTokens(Math.round(v));
      };
      var dayTip = function (d) {
        var io = safeNonNeg(d.input) + safeNonNeg(d.output);
        var total = io + safeNonNeg(d.cacheCreate) + safeNonNeg(d.cacheRead);
        var usd = formatUsd(d.cost);
        return textOf(d.date)
          + ' · 总 Token ' + formatTokens(total)
          + '（输入 ' + formatTokens(d.input) + ' / 输出 ' + formatTokens(d.output)
          + ' / 缓存写 ' + formatTokens(d.cacheCreate) + ' / 缓存读 ' + formatTokens(d.cacheRead) + '）'
          + (usd ? ' · 估算 ' + usd : '');
      };

      var chartBlock = appendUsageDailyVChart(el.usageTokensBody, '按天趋势', days, dayVal, dayFmt, dayTip, false, metricTabs);

      var maxDay = 0;
      days.forEach(function (d) {
        var v = dayVal(d);
        if (v > maxDay) {
          maxDay = v;
        }
      });
      var detailWrap = document.createElement('details');
      detailWrap.className = 'usage-other-group';
      detailWrap.open = !!(days.length <= 7);
      var detailSummary = document.createElement('summary');
      detailSummary.className = 'usage-other-summary';
      detailSummary.appendChild(make('span', 'usage-other-title', '查看逐日明细（' + days.length + ' 天）'));
      detailWrap.appendChild(detailSummary);

      var dayListClass = days.length > 10 ? 'usage-bar-list usage-day-list usage-day-list-long' : 'usage-bar-list usage-day-list';
      var dayList = make('ul', dayListClass);
      days.forEach(function (d) {
        var v = dayVal(d);
        var row = make('li', 'usage-bar-row');
        row.title = dayTip(d);
        row.appendChild(make('span', 'usage-row-name usage-day-date', formatMonthDay(d.date)));

        var track = make('span', 'usage-bar-track');
        track.setAttribute('aria-hidden', 'true');
        track.appendChild(make('span', 'usage-bar-fill ' + usageBarWidthClass(v, maxDay)));
        row.appendChild(track);

        row.appendChild(make('span', 'usage-row-val', dayFmt(v)));
        dayList.appendChild(row);
      });
      detailWrap.appendChild(dayList);
      chartBlock.appendChild(detailWrap);
    }

    appendUsageClaudeLink();
  }

  function appendUsageClaudeLink() {
    var foot = make('div', 'usage-token-foot');
    foot.appendChild(make('span', 'usage-token-foot-text', '网页和 Desktop 的用量请在 claude.ai 查看'));
    var openBtn = make('button', 'btn small', '在专用浏览器中打开');
    openBtn.type = 'button';
    openBtn.addEventListener('click', function () {
      send('openLoginLink', { url: 'https://claude.ai/settings/usage' });
    });
    foot.appendChild(openBtn);
    el.usageTokensBody.appendChild(foot);
  }

  function renderUsage(usage) {
    if (usage && typeof usage === 'object') {
      state.usageData = usage;
      if (usage.range === 'today' || usage.range === '7d' || usage.range === '30d') {
        state.usageRange = usage.range;
      }
    } else if (!usage) {
      state.usageData = null;
    } else {
      return;
    }
    syncUsageRangeButtons();
    renderUsageTraffic(state.usageData);
    renderUsageTokens(state.usageData);
  }

  /* ---------- 后台看护 ---------- */

  function renderWatchdogAndAdvice(view) {
    if (el.homeWatchdogBanner && el.homeWatchdogText) {
      var wd = view && view.watchdog && typeof view.watchdog === 'object' ? view.watchdog : null;
      var showWd = !!(wd && ((!wd.healthy && wd.active) || wd.lastShutdownReason));
      if (showWd) {
        var msg = wd.healthy ? '' : textOf(wd.statusText);
        if (wd.lastShutdownReason && wd.lastShutdownDescription) {
          msg = (msg ? msg + '；' : '') + textOf(wd.lastShutdownDescription);
        }
        el.homeWatchdogText.textContent = msg;
        el.homeWatchdogBanner.hidden = false;
      } else {
        el.homeWatchdogBanner.hidden = true;
        el.homeWatchdogText.textContent = '';
      }
    }

  }

  function appendDiagLine(parent, label, value) {
    var row = make('p', 'diag-text', label + '：' + value);
    parent.appendChild(row);
  }

  function renderDiagnostics(view) {
    if (el.diagWatchdog) {
      clear(el.diagWatchdog);
      var wdCard = make('div', 'diag-card');
      var wdHead = make('div', 'diag-head');
      wdHead.appendChild(make('span', 'diag-title', '运行状态'));
      var wd = view && view.watchdog;
      if (wd) {
        wdHead.appendChild(make('span', 'diag-badge ' + (wd.healthy ? 'ok' : 'warn'),
          wd.healthy ? '正常' : (wd.active ? '异常' : '未启用')));
      }
      wdCard.appendChild(wdHead);
      if (!wd) {
        wdCard.appendChild(make('p', 'diag-text', '后台看护还没启动'));
      } else {
        appendDiagLine(wdCard, '详情', textOf(wd.statusText) || (wd.active ? '正常' : '未启用'));
        if (wd.lastShutdownDescription) {
          appendDiagLine(wdCard, '上次异常退出', textOf(wd.lastShutdownDescription));
        }
      }
      el.diagWatchdog.appendChild(wdCard);
    }
  }

  function renderSettings(view) {
    if (!el.settingsView) {
      return;
    }
    var s = view && view.settings && typeof view.settings === 'object' ? view.settings : null;
    var disabled = !!state.busy;
    if (el.settingsModeBadge) {
      el.settingsModeBadge.textContent = s ? (s.builtinMode ? '运行模式：自带内核' : '运行模式：Clash Verge') : '';
      el.settingsModeBadge.hidden = !s;
    }
    if (el.settingCodeNonessential) {
      el.settingCodeNonessential.checked = !!(s && s.disableNonessentialTraffic);
      el.settingCodeNonessential.disabled = disabled || !s;
    }
    if (el.settingCodeTelemetry) {
      el.settingCodeTelemetry.checked = !!(s && s.disableTelemetry);
      el.settingCodeTelemetry.disabled = disabled || !s;
    }
    if (el.settingCodeErrorReporting) {
      el.settingCodeErrorReporting.checked = !!(s && s.disableErrorReporting);
      el.settingCodeErrorReporting.disabled = disabled || !s;
    }
    if (el.settingFailoverAuto) {
      el.settingFailoverAuto.checked = !s || textOf(s.failoverMode) !== 'fixed';
      el.settingFailoverAuto.disabled = disabled || !s;
    }
    if (el.settingsFailoverDesc && s) {
      var bc = safeNonNeg(s.backupCount);
      el.settingsFailoverDesc.textContent = '当前已配置 ' + bc + ' 条备用线路。主线路超时时自动按顺序尝试备用线路；关闭后只守住当前主线路，宁可断网也不自动换线。';
    }
    if (el.settingAutostart) {
      el.settingAutostart.checked = !!(s && s.autoStart);
      el.settingAutostart.disabled = disabled || !s;
    }
    if (el.settingFirefoxTerms) {
      el.settingFirefoxTerms.checked = !!(s && s.skipFirefoxTerms);
      el.settingFirefoxTerms.disabled = disabled || !s;
    }
    if (el.settingChangeSource) {
      el.settingChangeSource.hidden = !!(s && !s.builtinMode);
      el.settingChangeSource.disabled = disabled;
    }
    if (el.settingConvertBuiltin) {
      el.settingConvertBuiltin.hidden = !!(s && s.builtinMode);
      el.settingConvertBuiltin.disabled = disabled;
    }
    if (el.settingCleanVergeRemnant) {
      el.settingCleanVergeRemnant.hidden = !(s && s.builtinMode);
      el.settingCleanVergeRemnant.disabled = disabled;
    }
    [
      el.settingUpdateSub, el.settingSwitchBackup, el.settingReinstallBrowser,
      el.settingNewHosts, el.settingFirewallTest, el.settingEnvCheck,
      el.settingResetQuarantine, el.settingDisarm
    ].forEach(function (btn) {
      if (btn) {
        btn.disabled = disabled;
      }
    });
  }

  /* ---------- B8: Claude 新网址 ---------- */

  var HOST_ACTION_OPTIONS = [
    // "走开发工具线路" was cancelled (user decision 2026-11-17): only the default and "拒绝".
    { value: 'claude', label: '走 Claude 线路（默认）' },
    { value: 'reject', label: '拒绝' }
  ];

  function openNewHostsModal() {
    if (!el.newHostsModal) {
      return;
    }
    state.newHostsReturn = document.activeElement;
    el.newHostsModal.hidden = false;
    renderNewHostsModal(state.view);
    if (el.newHostsList) {
      el.newHostsList.scrollTop = 0;
    }
    if (el.newHostsClose) {
      el.newHostsClose.focus();
    }
  }

  function closeNewHostsModal(restoreFocus) {
    if (!el.newHostsModal || el.newHostsModal.hidden) {
      return;
    }
    el.newHostsModal.hidden = true;
    if (restoreFocus !== false && state.newHostsReturn) {
      focusIfPossible(state.newHostsReturn);
    }
  }

  function renderNewHostsModal(view, fromPublish) {
    if (!el.newHostsModal || !el.newHostsList) {
      return;
    }
    var data = view && view.newHosts && typeof view.newHosts === 'object' ? view.newHosts : null;
    if (el.newHostsToolsNote) {
      el.newHostsToolsNote.textContent = '这里列出 Claude 用过、但不在已知清单里的网址，默认都走 Claude 线路。只有确认不需要的网址（例如统计、广告）才建议改成「拒绝」。';
    }
    if (el.newHostsMeta) {
      var totalCount = data && Array.isArray(data.items) ? data.items.length : 0;
      var noDomain = data && typeof data.noDomainCount === 'number' ? data.noDomainCount : 0;
      el.newHostsMeta.textContent = '已记录 ' + totalCount + ' 个网址 · 没有域名的连接 ' + noDomain + ' 次';
    }
    if (el.newHostsSaveError) {
      var saveErr = data && textOf(data.lastSaveError);
      el.newHostsSaveError.textContent = saveErr || '';
      el.newHostsSaveError.hidden = !saveErr;
    }
    if (el.newHostsRefresh) {
      el.newHostsRefresh.disabled = !!state.busy;
    }

    // A background status push must not rebuild the rows while the user is choosing in a dropdown.
    var active = document.activeElement;
    if (fromPublish && active && active.tagName === 'SELECT' && el.newHostsList.contains(active)) {
      return;
    }
    var prevScrollTop = el.newHostsList.scrollTop;
    // The element that actually scrolls may be an ancestor; clearing the list collapses its height and
    // snaps that ancestor back to the top (every dropdown change / status refresh lost the user's place).
    var scrolledAncestors = [];
    for (var anc = el.newHostsList.parentNode; anc && anc !== document.body && anc.nodeType === 1; anc = anc.parentNode) {
      if (anc.scrollTop > 0) {
        scrolledAncestors.push({ node: anc, top: anc.scrollTop });
      }
    }
    var restoreAncestors = function () {
      scrolledAncestors.forEach(function (s) { s.node.scrollTop = s.top; });
    };
    clear(el.newHostsList);
    var items = data && Array.isArray(data.items) ? data.items : [];
    if (items.length === 0) {
      el.newHostsList.appendChild(make('p', 'about-para', '还没有发现新网址'));
      return;
    }

    items.forEach(function (item) {
      if (!item || !item.host) {
        return;
      }
      var row = make('div', 'new-host-row');
      var top = make('div', 'new-host-top');
      top.appendChild(make('span', 'new-host-name', textOf(item.host)));

      var badges = make('div', 'new-host-controls');
      badges.appendChild(make('span', 'diag-badge ' + (item.evidence === 'snapshot' ? 'ok' : ''),
        item.evidence === 'snapshot' ? '已确认' : '仅在日志里见过'));
      if (item.overriddenByKnownList) {
        badges.appendChild(make('span', 'diag-badge warn', '属于 Claude，不能改'));
      }
      top.appendChild(badges);
      row.appendChild(top);

      var info = make('div', 'new-host-meta',
        '首次 ' + textOf(item.firstSeen)
        + ' · 最近 ' + textOf(item.lastSeen)
        + ' · 见到 ' + (item.snapshotCount || 0) + ' 次'
        + (item.usersText ? ' · 程序：' + textOf(item.usersText) : ''));
      row.appendChild(info);

      var controls = make('div', 'new-host-controls');
      var select = document.createElement('select');
      select.className = 'new-host-select';
      select.setAttribute('aria-label', '设置 ' + textOf(item.host) + ' 怎么走');
      HOST_ACTION_OPTIONS.forEach(function (opt) {
        var o = document.createElement('option');
        o.value = opt.value;
        o.textContent = opt.label;
        select.appendChild(o);
      });

      var draft = Object.prototype.hasOwnProperty.call(state.hostDrafts, item.host)
        ? state.hostDrafts[item.host]
        : (textOf(item.rawAction) || 'claude');
      select.value = draft;
      if (!select.value) {
        select.value = 'claude';
      }
      var locked = !item.editable || !!state.busy || state.hostSubmitting === item.host;
      select.disabled = locked;
      select.addEventListener('change', function () {
        state.hostDrafts[item.host] = select.value;
        // Update this row in place: re-rendering the whole list here made it jump back to the top.
        applyBtn.disabled = locked || select.value === (textOf(item.rawAction) || 'claude');
      });
      controls.appendChild(select);

      var applyBtn = make('button', 'btn primary small', state.hostSubmitting === item.host ? '应用中…' : '应用');
      applyBtn.type = 'button';
      applyBtn.disabled = locked || select.value === (textOf(item.rawAction) || 'claude');
      applyBtn.addEventListener('click', function () {
        if (locked) {
          return;
        }
        var chosen = select.value;
        var submit = function () {
          state.hostSubmitting = item.host;
          renderNewHostsModal(state.view);
          send('setHostRoute', { host: item.host, action: chosen });
        };
        // Every change restarts the core (Clash Verge itself in Verge mode): always ask, also when reverting.
        var applyNote = textOf(data && data.applyNote) || '应用时 Claude 会断开几秒。';
        openConfirm({
          title: chosen === 'claude' ? '改回走 Claude 线路？' : '拒绝访问这个网址？',
          text: chosen === 'claude'
            ? textOf(item.host) + ' 会恢复默认，走 Claude 线路。' + applyNote
            : textOf(item.host) + ' 以后会被拒绝；如果 Claude 需要它，相关功能会打不开。' + applyNote,
          okText: chosen === 'claude' ? '改回默认' : '拒绝这个网址',
          onOk: submit
        });
      });
      controls.appendChild(applyBtn);

      if (item.applyStatus) {
        controls.appendChild(make('span', 'new-host-status', textOf(item.applyStatus)));
      }
      row.appendChild(controls);

      if (item.lockReason) {
        row.appendChild(make('p', 'new-host-lock', textOf(item.lockReason)));
      }

      el.newHostsList.appendChild(row);
    });
    el.newHostsList.scrollTop = prevScrollTop;
    restoreAncestors();
  }

  /* ---------- 更多菜单 ---------- */

  function buildMenu() {
    clear(el.menu);
    var settings = state.view && state.view.settings;
    var isBuiltin = settings ? !!settings.builtinMode : null;
    MORE_GROUPS.forEach(function (group) {
      var wrap = make('div', 'menu-group');
      wrap.appendChild(make('div', 'menu-label', group.label));
      var visibleCount = 0;
      group.items.forEach(function (item) {
        var tz = state.view && state.view.timeZone;
        if (item.action === 'restoreAutoTimeZone' && !(tz && tz.autoTimeZoneOriginal)) return;
        if (item.action === 'disableAutoTimeZone' && !(tz && tz.autoDisableBlocked)) return;
        // 按当前运行模式隐藏不可用的菜单项，避免用户点完才弹出不适用提示。
        if (item.action === 'convertToBuiltin' && isBuiltin === true) return;
        if (item.action === 'changeLineSource' && isBuiltin === false) return;
        if (item.action === 'cleanVergeRemnant' && isBuiltin === false) return;
        var button = make('button', 'menu-item' + (item.danger ? ' danger' : ''));
        button.type = 'button';
        button.setAttribute('role', 'menuitem');
        button.setAttribute('data-action', item.action);
        button.appendChild(icon(item.icon));
        // W47: names the program the lines came from ("从 Mesl 重新读取线路").
        var sources = state.view && state.view.lineSources;
        var text = item.action === 'rereadVerge' && sources && textOf(sources.rereadText) ? textOf(sources.rereadText) : item.text;
        button.appendChild(make('span', '', text));
        button.addEventListener('click', function () {
          onMenuAction(item.action);
        });
        wrap.appendChild(button);
        visibleCount += 1;
      });
      if (visibleCount > 0) {
        el.menu.appendChild(wrap);
      }
    });
    state.menuBuilt = true;
  }

  function openMenu(fromRail) {
    if (state.busy) {
      return;
    }
    closeTzPopover(false);
    buildMenu();
    state.menuOpen = true;
    state.menuFromRail = !!fromRail;
    state.menuReturn = document.activeElement;
    el.menu.classList.toggle('from-rail', state.menuFromRail);
    el.menu.hidden = false;
    el.more.setAttribute('aria-expanded', state.menuFromRail ? 'false' : 'true');
    el.navMore.setAttribute('aria-expanded', state.menuFromRail ? 'true' : 'false');
    var first = el.menu.querySelector('.menu-item:not(:disabled)');
    if (first) {
      first.focus();
    }
  }

  function closeMenu(restoreFocus) {
    if (!state.menuOpen) {
      return;
    }
    state.menuOpen = false;
    el.menu.hidden = true;
    el.more.setAttribute('aria-expanded', 'false');
    el.navMore.setAttribute('aria-expanded', 'false');
    if (restoreFocus !== false) {
      focusIfPossible(state.menuReturn);
    }
  }

  function toggleMenu(fromRail) {
    if (state.menuOpen && state.menuFromRail === !!fromRail) {
      closeMenu();
    } else {
      openMenu(fromRail);
    }
  }

  function onMenuAction(action) {
    closeMenu();
    if (action === 'newHosts') {
      openNewHostsModal();
      send('getNewHosts');
      return;
    }
    if (action === 'changeLineSource') {
      openLineSourcePicker();
    }
    // disarm / disconnect: the backend asks once (shown as a page confirm); asking here too gave two dialogs.

    send('menu', { action: action });
  }

  /* ---------- 确认层 ---------- */

  function replyConfirm(id, ok) {
    if (!id || state.backendConfirmDone[id]) {
      return;
    }
    state.backendConfirmDone[id] = true;
    send('confirmReply', { id: id, ok: ok ? 'true' : 'false' });
  }

  function getConfirmRadioValue() {
    if (!el.confirmRadioGroup || el.confirmRadioGroup.hidden) {
      return '';
    }
    var checkedRadio = el.confirmRadioGroup.querySelector('input[type="radio"]:checked');
    return checkedRadio ? checkedRadio.value : '';
  }

  function hideConfirm() {
    if (el.confirm.hidden) {
      return;
    }
    el.confirm.hidden = true;
    el.confirm.classList.remove('is-warning');
    el.confirmText.hidden = false;
    if (el.confirmRadioGroup) {
      el.confirmRadioGroup.hidden = true;
      clear(el.confirmRadioGroup);
    }
    if (el.confirmCheckRow) {
      el.confirmCheckRow.hidden = true;
      el.confirmCheckText.textContent = '';
    }
    state.confirmMode = null;
    state.confirmOnOk = null;
    state.confirmOnCancel = null;
    state.backendConfirmId = null;
    state.pending = null;
    var returnFocus = state.confirmReturn;
    state.confirmReturn = null;
    focusIfPossible(returnFocus);
  }

  function openConfirm(config) {
    var backendId = textOf(config.backendId);
    var mode = backendId ? 'backend' : 'page';
    if (mode === 'backend' && state.backendConfirmDone[backendId]) {
      return false;
    }
    if (mode === 'page' && state.confirmMode === 'backend') {
      return false;
    }
    if (mode === 'backend' && state.confirmMode === 'page') {
      closeConfirm();
    } else if (mode === 'backend' && state.confirmMode === 'backend') {
      hideConfirm();
    }

    var warning = mode === 'backend' && textOf(config.tone) === 'warning';
    state.confirmMode = mode;
    state.pending = mode === 'page' ? (config.command || null) : null;
    state.confirmOnOk = mode === 'page' && typeof config.onOk === 'function'
      ? config.onOk
      : null;
    state.confirmOnCancel = mode === 'page' && typeof config.onCancel === 'function'
      ? config.onCancel
      : null;
    state.backendConfirmId = backendId || null;
    state.confirmReturn = document.activeElement;
    el.confirmTitle.textContent = textOf(config.title) || '请确认';
    var bodyText = textOf(config.text);
    el.confirmText.textContent = bodyText;
    el.confirmText.hidden = !bodyText;
    if (mode === 'page' && Array.isArray(config.radios) && config.radios.length > 0 && el.confirmRadioGroup) {
      clear(el.confirmRadioGroup);
      var anyChecked = false;
      config.radios.forEach(function (item) {
        if (!item || typeof item !== 'object') {
          return;
        }
        var row = make('label', 'dialog-radio');
        var input = document.createElement('input');
        input.type = 'radio';
        input.name = 'confirm-radio';
        input.value = textOf(item.value);
        if (item.checked === true && !anyChecked) {
          input.checked = true;
          anyChecked = true;
        }
        row.appendChild(input);
        row.appendChild(make('span', '', textOf(item.label)));
        el.confirmRadioGroup.appendChild(row);
      });
      if (!anyChecked && el.confirmRadioGroup.firstChild) {
        var firstRadio = el.confirmRadioGroup.querySelector('input[type="radio"]');
        if (firstRadio) {
          firstRadio.checked = true;
        }
      }
      el.confirmRadioGroup.hidden = el.confirmRadioGroup.childNodes.length === 0;
    } else if (el.confirmRadioGroup) {
      el.confirmRadioGroup.hidden = true;
      clear(el.confirmRadioGroup);
    }
    if (mode === 'page' && config.checkboxText && el.confirmCheckRow) {
      el.confirmCheckText.textContent = textOf(config.checkboxText);
      el.confirmCheck.checked = config.checkboxChecked !== false;
      el.confirmCheckRow.hidden = false;
    } else if (el.confirmCheckRow) {
      el.confirmCheckRow.hidden = true;
      el.confirmCheckText.textContent = '';
    }
    el.confirmOk.textContent = textOf(config.okText)
      || (mode === 'backend' ? (warning ? '仍然继续' : '继续') : '确定');
    el.confirmCancel.textContent = textOf(config.cancelText) || '取消';
    el.confirmOk.className = (mode === 'backend' || config.okTone === 'primary') ? 'btn primary' : 'btn danger';
    if (warning) {
      el.confirm.classList.add('is-warning');
    } else {
      el.confirm.classList.remove('is-warning');
    }
    el.confirm.hidden = false;
    el.confirmCancel.focus();
    return true;
  }

  function showBackendConfirm(message) {
    if (!message || typeof message !== 'object') {
      return;
    }
    var id = textOf(message.id);
    if (!id || !/^c-[0-9a-f]{12}$/.test(id) || state.backendConfirmDone[id]) {
      return;
    }
    if (state.confirmMode === 'backend' && state.backendConfirmId === id) {
      return;
    }
    openConfirm({
      backendId: id,
      title: message.title,
      text: message.text,
      okText: message.okText,
      cancelText: message.cancelText,
      tone: message.tone
    });
  }

  function closeConfirm() {
    if (el.confirm.hidden) {
      return;
    }
    var mode = state.confirmMode;
    var id = state.backendConfirmId;
    var onCancel = state.confirmOnCancel;
    hideConfirm();
    if (mode === 'backend') {
      replyConfirm(id, false);
    } else if (onCancel) {
      onCancel();
    }
  }

  function onConfirmOk() {
    if (el.confirm.hidden) {
      return;
    }
    var mode = state.confirmMode;
    var command = state.pending;
    var onOk = state.confirmOnOk;
    var id = state.backendConfirmId;
    var checked = el.confirmCheck ? el.confirmCheck.checked : true;
    var radioValue = getConfirmRadioValue();
    hideConfirm();
    if (mode === 'backend') {
      replyConfirm(id, true);
    } else if (onOk) {
      onOk(checked, radioValue);
    } else if (command) {
      send(command.kind, command.args);
    }
  }

  /* ---------- 时区浮层 ---------- */

  function openTzPopover() {
    if (el.tzWrap.hidden) {
      return;
    }
    closeMenu(false);
    state.tzOpen = true;
    state.tzReturn = el.tzPill;
    el.tzPopover.hidden = false;
    el.tzPill.setAttribute('aria-expanded', 'true');
    if (!el.tzMode.disabled) {
      el.tzMode.focus();
    } else {
      el.tzPopover.focus();
    }
  }

  function closeTzPopover(restoreFocus) {
    if (!state.tzOpen) {
      return;
    }
    state.tzOpen = false;
    el.tzPopover.hidden = true;
    el.tzPill.setAttribute('aria-expanded', 'false');
    if (restoreFocus !== false) {
      focusIfPossible(state.tzReturn || el.tzPill);
    }
  }

  function toggleTzPopover() {
    if (state.tzOpen) {
      closeTzPopover(true);
    } else {
      openTzPopover();
    }
  }

  /* ---------- 事件 ---------- */

  function onDocumentClick(event) {
    if (state.tzOpen && !el.tzPopover.contains(event.target) && !el.tzPill.contains(event.target)) {
      var interactive = event.target && typeof event.target.closest === 'function'
        ? event.target.closest('button, a, input, select, [tabindex]')
        : null;
      closeTzPopover(!interactive);
    }
    if (!state.menuOpen) {
      return;
    }
    if (el.menu.contains(event.target) || el.more.contains(event.target) || el.navMore.contains(event.target)) {
      return;
    }
    closeMenu();
  }

  function onDocumentKeydown(event) {
    if (!el.confirm.hidden) {
      return;
    }
    if (event.key === 'Escape') {
      if (el.newHostsModal && !el.newHostsModal.hidden) {
        event.preventDefault();
        closeNewHostsModal(true);
        return;
      }
      if (el.toolPicker && !el.toolPicker.hidden) {
        event.preventDefault();
        closeToolPicker(true);
        return;
      }
      if (el.lineSourcePicker && !el.lineSourcePicker.hidden) {
        event.preventDefault();
        closeLineSourcePicker(true);
        return;
      }
      if (el.newHostsModal && !el.newHostsModal.hidden) {
        event.preventDefault();
        closeNewHostsModal(true);
        return;
      }
      if (state.tzOpen) {
        event.preventDefault();
        closeTzPopover(true);
        return;
      }
      if (state.menuOpen) {
        event.preventDefault();
        closeMenu();
        return;
      }
      if (state.accountMenuId) {
        event.preventDefault();
        state.accountMenuId = null;
        state.accountsListSig = '';
        if (state.view) {
          renderAccounts(state.view);
        }
      }
    }
  }

  function onHostMessage(event) {
    var message = event && event.data;
    if (typeof message === 'string') {
      try {
        message = JSON.parse(message);
      } catch (e) {
        return;
      }
    }
    if (!message || typeof message !== 'object') {
      return;
    }
    if (message.type === 'confirm') {
      showBackendConfirm(message);
      return;
    }
    if (message.type === 'reply') {
      var reply = message.reply;
      if (reply && window.AegBridge && window.AegBridge.isLocalPanelRequestId
          && window.AegBridge.isLocalPanelRequestId(reply.requestId)) return;
      handleReply(reply);
    }
  }

  function bindEvents() {
    el.recheck.addEventListener('click', function () {
      send('recheck');
    });
    el.switchLine.addEventListener('click', function () {
      send('menu', { action: 'reselectLine' });
    });
    el.repair.addEventListener('click', function () {
      if (!el.repair.disabled) {
        send('repair');
      }
    });
    el.disconnect.addEventListener('click', function () {
      if (el.disconnect.disabled || state.confirmMode === 'backend') {
        return;
      }
      send('disconnect');

    });
    el.monitor.addEventListener('change', function () {
      send('setMonitor', { on: el.monitor.checked ? 'true' : 'false' });
    });
    el.tzPill.addEventListener('click', toggleTzPopover);
    el.tzAccept.addEventListener('click', function () {
      if (!state.busy) {
        send('setTimeZoneChoice', { choice: 'accept' });
      }
    });
    el.tzDecline.addEventListener('click', function () {
      if (!state.busy) {
        send('setTimeZoneChoice', { choice: 'decline' });
      }
    });
    el.tzMode.addEventListener('change', function () {
      if (state.busy) {
        var currentMode = state.view && state.view.timeZone ? state.view.timeZone.mode : 'auto';
        el.tzMode.checked = currentMode !== 'off';
        return;
      }
      send('setTimeZoneMode', { mode: el.tzMode.checked ? 'auto' : 'off' });
    });
    el.toolsExit.addEventListener('change', function () {
      if (!state.busy && el.toolsExit.value) {
        send('setToolsExit', { id: el.toolsExit.value });
      }
    });
    el.testTools.addEventListener('click', function () {
      send('testToolsExit');
    });
    el.addProgram.addEventListener('click', function () {
      if (!el.addProgram.disabled) {
        openToolPicker();
      }
    });
    el.toolPickerBrowse.addEventListener('click', function () {
      if (!state.busy) {
        send('addToolProgram', {});
      }
    });
    el.toolPickerClose.addEventListener('click', function () {
      closeToolPicker(true);
    });
    el.toolPickerSearch.addEventListener('input', function () {
      renderToolPicker(state.view);
    });
    el.toolPicker.addEventListener('click', function (event) {
      if (event.target === el.toolPicker) {
        closeToolPicker(true);
      }
    });
    el.toolPicker.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeToolPicker(true);
      }
    });
    el.lineSourceClose.addEventListener('click', function () {
      closeLineSourcePicker(true);
    });
    el.lineSourcePicker.addEventListener('click', function (event) {
      if (event.target === el.lineSourcePicker) {
        closeLineSourcePicker(true);
      }
    });
    el.lineSourcePicker.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeLineSourcePicker(true);
      }
    });
    el.openToolsTerminal.addEventListener('click', function () {
      if (!state.busy) {
        send('openToolsTerminal', {});
      }
    });
    el.copyToolsProxy.addEventListener('click', function () {
      if (!state.busy && state.toolsProxy) {
        send('copyToolsProxy', {});
      }
    });
    el.toolsConvert.addEventListener('click', function () {
      if (!state.busy) {
        send('menu', { action: 'convertToBuiltin' });
      }
    });
    el.toolsRestrict.addEventListener('change', function () {
      if (state.busy || state.confirmMode === 'backend') {
        el.toolsRestrict.checked = state.currentRestrict;
        return;
      }
      if (!el.toolsRestrict.checked) {
        if (state.currentRestrict) {
          send('setToolsRestrict', { on: 'false' });
        }
        return;
      }
      if (state.currentRestrict) {
        return;
      }
      openConfirm({
        title: '只允许列表里的程序使用这个出口？',
        text: '开启后，只有列表里的程序能使用开发工具出口，其他程序会被拒绝。切换时 Claude 会断开几秒，正在进行的对话可能中断。继续吗？',
        okText: '开启',
        command: { kind: 'setToolsRestrict', args: { on: 'true' } },
        onCancel: function () {
          el.toolsRestrict.checked = false;
        }
      });
    });
    el.copyHelp.addEventListener('click', function () {
      send('copyHelpInfo');
    });
    el.logToggle.addEventListener('click', function () {
      state.logOpen = !state.logOpen;
      el.logPanel.hidden = !state.logOpen;
      el.logToggle.setAttribute('aria-expanded', state.logOpen ? 'true' : 'false');
      if (state.logOpen) {
        updateLog(state.view && state.view.log, true);
      }
    });
    el.more.addEventListener('click', function () { toggleMenu(false); });
    el.navMore.addEventListener('click', function () { toggleMenu(true); });
    if (el.openLoginLinkBtn) {
      el.openLoginLinkBtn.addEventListener('click', function () {
        if (!state.busy) {
          send('menu', { action: 'openLink' });
        }
      });
    }
    el.navHome.addEventListener('click', function () {
      setPage('home');
    });
    el.navAccounts.addEventListener('click', function () {
      setPage('accounts');
    });
    if (el.navUsage) {
      el.navUsage.addEventListener('click', function () {
        setPage('usage');
      });
    }
    if (el.navSettings) {
      el.navSettings.addEventListener('click', function () {
        setPage('settings');
      });
    }
    el.navAbout.addEventListener('click', function () {
      setPage('about');
    });
    if (el.usageRefresh) {
      el.usageRefresh.addEventListener('click', function () {
        send('getUsage', { range: state.usageRange });
      });
    }
    if (el.settingCodeNonessential) {
      el.settingCodeNonessential.addEventListener('change', function () {
        send('setCodePrivacy', { key: 'nonessential', on: el.settingCodeNonessential.checked ? 'true' : 'false' });
      });
    }
    if (el.settingCodeTelemetry) {
      el.settingCodeTelemetry.addEventListener('change', function () {
        send('setCodePrivacy', { key: 'telemetry', on: el.settingCodeTelemetry.checked ? 'true' : 'false' });
      });
    }
    if (el.settingCodeErrorReporting) {
      el.settingCodeErrorReporting.addEventListener('change', function () {
        send('setCodePrivacy', { key: 'errorReporting', on: el.settingCodeErrorReporting.checked ? 'true' : 'false' });
      });
    }
    if (el.settingFailoverAuto) {
      el.settingFailoverAuto.addEventListener('change', function () {
        send('setFailoverMode', { mode: el.settingFailoverAuto.checked ? 'auto' : 'fixed' });
      });
    }
    if (el.settingAutostart) {
      el.settingAutostart.addEventListener('change', function () {
        var s = state.view && state.view.settings;
        el.settingAutostart.checked = !!(s && s.autoStart);
        send('menu', { action: 'autoStart' });
      });
    }
    if (el.settingFirefoxTerms) {
      el.settingFirefoxTerms.addEventListener('change', function () {
        var s = state.view && state.view.settings;
        el.settingFirefoxTerms.checked = !!(s && s.skipFirefoxTerms);
        send('menu', { action: 'firefoxTerms' });
      });
    }
    [
      [el.settingUpdateSub, 'updateSubscription'],
      [el.settingSwitchBackup, 'switchPinned'],
      [el.settingChangeSource, 'changeLineSource'],
      [el.settingConvertBuiltin, 'convertToBuiltin'],
      [el.settingReinstallBrowser, 'reinstallBrowser'],
      [el.settingFixBrowsing, 'fixBrowsing'],
      [el.settingNewHosts, 'newHosts'],
      [el.settingFirewallTest, 'firewallSelfTest'],
      [el.settingEnvCheck, 'environmentCheck'],
      [el.settingOpenLogs, 'openLogDir'],
      [el.settingExportLogs, 'exportLogs'],
      [el.settingCleanVergeRemnant, 'cleanVergeRemnant'],
      [el.settingResetQuarantine, 'resetQuarantine'],
      [el.settingDisarm, 'disarm']
    ].forEach(function (pair) {
      if (pair[0]) {
        pair[0].addEventListener('click', function () {
          onMenuAction(pair[1]);
        });
      }
    });
    if (el.usageRangeToday) {
      el.usageRangeToday.addEventListener('click', function () {
        setUsageRange('today');
      });
    }
    if (el.usageRange7d) {
      el.usageRange7d.addEventListener('click', function () {
        setUsageRange('7d');
      });
    }
    if (el.usageRange30d) {
      el.usageRange30d.addEventListener('click', function () {
        setUsageRange('30d');
      });
    }

    function submitEnableAccounts() {
      if (el.accountsEnableBtn.disabled) {
        return;
      }
      var name = validateAccountName(el.accountsEnableName.value);
      if (!name) {
        el.accountsEnableError.textContent = '账号名称请用 1–20 个字';
        el.accountsEnableError.hidden = false;
        return;
      }
      el.accountsEnableError.hidden = true;
      el.accountsEnableError.textContent = '';
      send('enableAccounts', { name: name });
    }

    el.accountsEnableBtn.addEventListener('click', submitEnableAccounts);
    el.accountsEnableName.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') {
        event.preventDefault();
        submitEnableAccounts();
      }
    });

    el.accountsNoticeClose.addEventListener('click', function () {
      state.preserveNoticeOnce = false;
      setAccountsNotice('');
    });
    el.accountsLastErrorClose.addEventListener('click', function () {
      state.lastErrorDismissed = true;
      el.accountsLastError.hidden = true;
    });
    el.accountsRetryRecovery.addEventListener('click', function () {
      if (!el.accountsRetryRecovery.disabled) {
        send('retryAccountRecovery', {});
      }
    });
    el.accountsRecoveryCopyHelp.addEventListener('click', function () {
      send('copyHelpInfo');
    });
    el.accountsResyncBtn.addEventListener('click', function () {
      if (!el.accountsResyncBtn.disabled) {
        send('resyncAccount', {});
      }
    });
    el.homeResyncBtn.addEventListener('click', function () {
      if (!el.homeResyncBtn.disabled) {
        send('resyncAccount', {});
      }
    });
    if (el.homeIdentityBanner) {
      el.homeIdentityBanner.addEventListener('click', function () {
        setPage('accounts');
      });
    }
    el.desktopUpdateBtn.addEventListener('click', function () {
      if (!el.desktopUpdateBtn.disabled) {
        send('reauthorizeDesktop', {});
      }
    });

    el.accountsBackBtn.addEventListener('click', function () {
      if (el.accountsBackBtn.disabled) {
        return;
      }
      var accounts = hasAccountsData(state.view) ? state.view.accounts : null;
      var prevId = accounts ? textOf(accounts.previous) : '';
      var items = accounts && Array.isArray(accounts.items) ? accounts.items : [];
      var prevItem = prevId ? findAccount(items, prevId) : null;
      if (prevId) {
        state.accountMenuId = null;
        state.accountEdit = null;
        requestSwitchAccount(prevId, prevItem);
      }
    });

    if (el.accountsExpToggle) {
      el.accountsExpToggle.addEventListener('change', function () {
        var accounts = hasAccountsData(state.view) ? state.view.accounts : null;
        var ds = accounts && accounts.desktopSwap && typeof accounts.desktopSwap === 'object'
          ? accounts.desktopSwap
          : null;
        var currentEnabled = !!(ds && ds.enabled === true);
        var passed = !!(ds && ds.experimentsPassed !== false);
        var available = !!(ds && ds.available !== false);
        var locked = !accounts
          || !!state.busy
          || accounts.recovering === true
          || !!(accounts.switching && typeof accounts.switching === 'object');

        if (!ds || locked || !passed || !available || state.confirmMode === 'backend') {
          el.accountsExpToggle.checked = currentEnabled;
          return;
        }
        if (!el.accountsExpToggle.checked) {
          if (currentEnabled) {
            send('setDesktopSwap', { on: 'false' });
          }
          return;
        }
        if (currentEnabled) {
          return;
        }
        openConfirm({
          title: '打开 Claude Desktop 工作区切换？',
          text: '打开后，切换账号会同时切换 Claude Desktop 的全部本地数据（登录、设置、本地任务）。切换前需要关闭 Claude Desktop。继续吗？',
          okText: '继续',
          okTone: 'primary',
          command: { kind: 'setDesktopSwap', args: { on: 'true' } },
          onCancel: function () {
            el.accountsExpToggle.checked = false;
          }
        });
      });
    }

    el.accountsDisable.addEventListener('click', function () {
      if (el.accountsDisable.disabled || state.busy) {
        return;
      }
      openConfirm({
        title: '关闭多账号？',
        text: '关闭后只用第一个账号。其他账号的登录资料和设置都会保留，以后重新开启多账号就能回来。需要先切回第一个账号。',
        okText: '关闭多账号',
        command: { kind: 'setAccountsEnabled', args: { on: 'false' } }
      });
    });
    el.accountsAddToggle.addEventListener('click', function () {
      if (!el.accountsAddToggle.disabled) {
        setAddFormOpen(!state.accountAddOpen);
      }
    });
    el.accountsAddCancel.addEventListener('click', function () {
      setAddFormOpen(false);
    });
    el.accountsAddForm.addEventListener('submit', function (event) {
      event.preventDefault();
      if (el.accountsAddSubmit.disabled) {
        return;
      }
      var name = validateAccountName(el.accountsAddName.value);
      if (!name) {
        el.accountsAddError.textContent = '账号名称请用 1–20 个字';
        el.accountsAddError.hidden = false;
        return;
      }
      var accountsData = hasAccountsData(state.view) ? state.view.accounts : null;
      var availableLines = normalizeAccountLines(accountsData && accountsData.lines);
      var selectedOrder = availableLines !== null
        ? normalizeSelectedOrder(state.addSelectedLines, availableLines, MAX_ACCOUNT_LINES)
        : normalizeBackups(el.accountsAddLineInput && el.accountsAddLineInput.value);
      if (selectedOrder.length === 0) {
        el.accountsAddError.textContent = availableLines !== null ? '请至少选择 1 条线路' : '请输入线路名';
        el.accountsAddError.hidden = false;
        return;
      }
      if (selectedOrder.length > MAX_ACCOUNT_LINES) {
        el.accountsAddError.textContent = '最多选择 ' + MAX_ACCOUNT_LINES + ' 条线路';
        el.accountsAddError.hidden = false;
        return;
      }
      el.accountsAddError.hidden = true;
      el.accountsAddError.textContent = '';
      var args = { name: name, lines: JSON.stringify(selectedOrder), ackShared: 'false' };
      state.pendingSharedAccount = { kind: 'addAccount', args: args, isAddForm: true };
      state.pendingFormClose = 'add';
      send('addAccount', args);
    });

    window.addEventListener('hashchange', function () {
      state.lineTestPending = null;
      state.lineTestReplyOverrides = Object.create(null);
      state.prepareSwitchId = null;
      state.prepareSwitchItem = null;
      state.preserveNoticeOnce = false;
      syncPageFromHash();
    });

    el.confirmCancel.addEventListener('click', function () {
      closeConfirm();
    });
    el.confirmOk.addEventListener('click', onConfirmOk);
    if (el.newHostsClose) {
      el.newHostsClose.addEventListener('click', function () {
        closeNewHostsModal(true);
      });
    }
    if (el.newHostsOpenDir) {
      el.newHostsOpenDir.addEventListener('click', function () {
        send('openNewHostsDir');
      });
    }
    if (el.newHostsRefresh) {
      el.newHostsRefresh.addEventListener('click', function () {
        if (!state.busy) {
          send('getNewHosts');
        }
      });
    }
    if (el.newHostsModal) {
      el.newHostsModal.addEventListener('click', function (event) {
        if (event.target === el.newHostsModal) {
          closeNewHostsModal(true);
        }
      });
    }
    el.confirm.addEventListener('click', function (event) {
      if (event.target === el.confirm) {
        closeConfirm();
      }
    });
    el.confirm.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeConfirm();
        return;
      }
      if (event.key !== 'Tab') {
        return;
      }
      var focusable = [];
      if (el.confirmRadioGroup && !el.confirmRadioGroup.hidden) {
        var activeRadio = el.confirmRadioGroup.querySelector('input[type="radio"]:checked:not(:disabled)')
          || el.confirmRadioGroup.querySelector('input[type="radio"]:not(:disabled)');
        if (activeRadio) {
          focusable.push(activeRadio);
        }
      }
      if (el.confirmCheckRow && !el.confirmCheckRow.hidden && el.confirmCheck && !el.confirmCheck.disabled) {
        focusable.push(el.confirmCheck);
      }
      focusable.push(el.confirmCancel, el.confirmOk);
      var activeEl = document.activeElement;
      var index = focusable.indexOf(activeEl);
      if (index < 0 && el.confirmRadioGroup && el.confirmRadioGroup.contains(activeEl)) {
        index = 0;
      }
      if (event.shiftKey) {
        if (index <= 0) {
          event.preventDefault();
          focusable[focusable.length - 1].focus();
        }
      } else if (index === focusable.length - 1 || index < 0) {
        event.preventDefault();
        focusable[0].focus();
      }
    });

    el.menu.addEventListener('keydown', function (event) {
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') {
        return;
      }
      var items = Array.prototype.slice.call(el.menu.querySelectorAll('.menu-item:not(:disabled)'));
      if (items.length === 0) {
        return;
      }
      var index = items.indexOf(document.activeElement);
      var next = event.key === 'ArrowDown'
        ? (index + 1) % items.length
        : (index - 1 + items.length) % items.length;
      event.preventDefault();
      items[next].focus();
    });

    document.addEventListener('click', onDocumentClick);
    document.addEventListener('keydown', onDocumentKeydown);
  }

  function init() {
    el = {
      status: byId('status'),
      statusIcon: byId('status-icon'),
      statusTitle: byId('status-title'),
      statusDetail: byId('status-detail'),
      busy: byId('busy'),
      busyText: byId('busy-text'),
      monitor: byId('monitor'),
      monitorText: byId('monitor-text'),
      disconnect: byId('disconnect'),
      recheck: byId('recheck'),
      switchLine: byId('switch-line'),
      lineSub: byId('line-sub'),
      pills: byId('pills'),
      tzWrap: byId('tz-wrap'),
      tzPill: byId('tz-pill'),
      tzPillText: byId('tz-pill-text'),
      tzPopover: byId('tz-popover'),
      tzMode: byId('tz-mode'),
      tzBanner: byId('tz-banner'),
      tzBannerIcon: byId('tz-banner-icon'),
      tzBannerText: byId('tz-banner-text'),
      tzBannerActions: byId('tz-banner-actions'),
      tzAccept: byId('tz-accept'),
      tzDecline: byId('tz-decline'),
      entries: byId('entries'),
      issues: byId('issues'),
      issueList: byId('issue-list'),
      repair: byId('repair'),
      toolsExit: byId('tools-exit'),
      testTools: byId('test-tools'),
      toolsNote: byId('tools-note'),
      toolsPrograms: byId('tools-programs'),
      addProgram: byId('add-program'),
      toolsRestrict: byId('tools-restrict'),
      toolsRestrictHint: byId('tools-restrict-hint'),
      toolsConvert: byId('tools-convert'),
      openToolsTerminal: byId('open-tools-terminal'),
      copyToolsProxy: byId('copy-tools-proxy'),
      toolsProxyText: byId('tools-proxy-text'),
      lineSourcePicker: byId('line-source-picker'),
      lineSourceClose: byId('line-source-close'),
      lineSourceStatus: byId('line-source-status'),
      lineSourceList: byId('line-source-list'),
      toolPicker: byId('tool-picker'),
      toolPickerBrowse: byId('tool-picker-browse'),
      toolPickerClose: byId('tool-picker-close'),
      toolPickerSearch: byId('tool-picker-search'),
      toolPickerStatus: byId('tool-picker-status'),
      toolPickerList: byId('tool-picker-list'),
      logPanel: byId('log-panel'),
      logLines: byId('log-lines'),
      logToggle: byId('log-toggle'),
      copyHelp: byId('copy-help'),
      more: byId('more'),
      navMore: byId('nav-more'),
      navHome: byId('nav-home'),
      navAccounts: byId('nav-accounts'),
      navUsage: byId('nav-usage'),
      navSettings: byId('nav-settings'),
      navAbout: byId('nav-about'),
      openLoginLinkBtn: byId('open-login-link-btn'),
      homeView: byId('home-view'),
      homeRecoveringBanner: byId('home-recovering-banner'),
      homeRecoveryFailedBanner: byId('home-recovery-failed-banner'),
      homeMismatchCard: byId('home-mismatch-card'),
      homeMismatchText: byId('home-mismatch-text'),
      homeResyncBtn: byId('home-resync-btn'),
      homeSwitchingBanner: byId('home-switching-banner'),
      desktopUpdateCard: byId('desktop-update-card'),
      desktopUpdateMsg: byId('desktop-update-msg'),
      desktopUpdateDetail: byId('desktop-update-detail'),
      desktopUpdateHint: byId('desktop-update-hint'),
      desktopUpdateBtn: byId('desktop-update-btn'),
      accountsView: byId('accounts-view'),
      usageView: byId('usage-view'),
      usageRangeToday: byId('usage-range-today'),
      usageRange7d: byId('usage-range-7d'),
      usageRange30d: byId('usage-range-30d'),
      usageRefresh: byId('usage-refresh'),
      settingsView: byId('settings-view'),
      settingsModeBadge: byId('settings-mode-badge'),
      settingsFailoverDesc: byId('settings-failover-desc'),
      settingCodeNonessential: byId('setting-code-nonessential'),
      settingCodeTelemetry: byId('setting-code-telemetry'),
      settingCodeErrorReporting: byId('setting-code-error-reporting'),
      settingFailoverAuto: byId('setting-failover-auto'),
      settingUpdateSub: byId('setting-update-sub'),
      settingSwitchBackup: byId('setting-switch-backup'),
      settingChangeSource: byId('setting-change-source'),
      settingConvertBuiltin: byId('setting-convert-builtin'),
      settingAutostart: byId('setting-autostart'),
      settingFirefoxTerms: byId('setting-firefox-terms'),
      settingReinstallBrowser: byId('setting-reinstall-browser'),
      settingFixBrowsing: byId('setting-fix-browsing'),
      settingNewHosts: byId('setting-new-hosts'),
      settingFirewallTest: byId('setting-firewall-test'),
      settingEnvCheck: byId('setting-env-check'),
      settingOpenLogs: byId('setting-open-logs'),
      settingExportLogs: byId('setting-export-logs'),
      settingCleanVergeRemnant: byId('setting-clean-verge-remnant'),
      settingResetQuarantine: byId('setting-reset-quarantine'),
      settingDisarm: byId('setting-disarm'),
      usageTrafficUnavailable: byId('usage-traffic-unavailable'),
      usageTrafficUnavailableText: byId('usage-traffic-unavailable-text'),
      usageClaudeCard: byId('usage-claude-card'),
      usageClaudeBody: byId('usage-claude-body'),
      usageTrafficNote: byId('usage-traffic-note'),
      usageOtherCard: byId('usage-other-card'),
      usageOtherBody: byId('usage-other-body'),
      usageTokensBody: byId('usage-tokens-body'),
      aboutView: byId('about-view'),
      aboutVersion: byId('about-version'),
      diagWatchdog: byId('diag-watchdog'),
      newHostsModal: byId('new-hosts-modal'),
      newHostsOpenDir: byId('new-hosts-open-dir'),
      newHostsRefresh: byId('new-hosts-refresh'),
      newHostsClose: byId('new-hosts-close'),
      newHostsToolsNote: byId('new-hosts-tools-note'),
      newHostsMeta: byId('new-hosts-meta'),
      newHostsSaveError: byId('new-hosts-save-error'),
      newHostsList: byId('new-hosts-list'),
      accountsRecoveringBanner: byId('accounts-recovering-banner'),
      accountsRecoveryFailedCard: byId('accounts-recovery-failed-card'),
      accountsRetryRecovery: byId('accounts-retry-recovery'),
      accountsRecoveryCopyHelp: byId('accounts-recovery-copy-help'),
      accountsMismatchCard: byId('accounts-mismatch-card'),
      accountsMismatchText: byId('accounts-mismatch-text'),
      accountsResyncBtn: byId('accounts-resync-btn'),
      accountsSwitching: byId('accounts-switching'),
      accountsSwitchIcon: byId('accounts-switch-icon'),
      accountsSwitchTitle: byId('accounts-switch-title'),
      accountsSwitchMsg: byId('accounts-switch-msg'),
      accountsSteps: byId('accounts-steps'),
      accountsUnavailable: byId('accounts-unavailable'),
      accountsUnavailableReason: byId('accounts-unavailable-reason'),
      accountsEnable: byId('accounts-enable'),
      accountsEnableName: byId('accounts-enable-name'),
      accountsEnableBtn: byId('accounts-enable-btn'),
      accountsEnableError: byId('accounts-enable-error'),
      accountsKycCard: byId('accounts-kyc-card'),
      accountsKycBody: byId('accounts-kyc-body'),
      accountsWorkspace: byId('accounts-workspace'),
      accountsNotice: byId('accounts-notice'),
      accountsNoticeText: byId('accounts-notice-text'),
      accountsNoticeClose: byId('accounts-notice-close'),
      accountsLastError: byId('accounts-last-error'),
      accountsLastErrorText: byId('accounts-last-error-text'),
      accountsLastErrorClose: byId('accounts-last-error-close'),
      accountsBackBtn: byId('accounts-back-btn'),
      accountsAddToggle: byId('accounts-add-toggle'),
      accountsDisable: byId('accounts-disable-btn'),
      accountsAddForm: byId('accounts-add-form'),
      accountsAddName: byId('accounts-add-name'),
      accountsAddLine: byId('accounts-add-line'),
      accountsAddError: byId('accounts-add-error'),
      accountsAddCancel: byId('accounts-add-cancel'),
      accountsAddSubmit: byId('accounts-add-submit'),
      accountsList: byId('accounts-list'),
      menu: byId('more-menu'),
      confirm: byId('confirm'),
      confirmTitle: byId('confirm-title'),
      confirmText: byId('confirm-text'),
      confirmCancel: byId('confirm-cancel'),
      confirmOk: byId('confirm-ok'),
      scroll: byId('scroll'),
      version: byId('version')
    };

    if (el.accountsAddLine && el.accountsAddLine.parentNode) {
      el.accountsAddLineInput = el.accountsAddLine;
      state.addLinePicker = createLinePicker({
        max: MAX_ACCOUNT_LINES,
        searchId: '',
        searchAriaLabel: '搜索线路',
        listAriaLabel: '选择线路（最多 ' + MAX_ACCOUNT_LINES + ' 条）',
        onChangeOrder: function (nextOrder) {
          state.addSelectedLines = nextOrder;
          state.addUntestedLines = state.addUntestedLines.filter(function (name) {
            return nextOrder.indexOf(name) >= 0;
          });
          el.accountsAddError.hidden = true;
          el.accountsAddError.textContent = '';
          if (hasAccountsData(state.view)) {
            syncAddLineControl(state.view.accounts, false);
          }
        },
        onTest: function (order) {
          el.accountsAddError.hidden = true;
          el.accountsAddError.textContent = '';
          startLinesTest(order);
        }
      });
      state.addLinePicker.root.hidden = true;
      el.accountsAddAllUsedHint = make('p', 'accounts-line-hint', ALL_LINES_USED_MSG);
      el.accountsAddAllUsedHint.hidden = true;
      var addLineParent = el.accountsAddLineInput.parentNode;
      addLineParent.insertBefore(state.addLinePicker.root, el.accountsAddLineInput.nextSibling);
      addLineParent.insertBefore(el.accountsAddAllUsedHint, state.addLinePicker.root.nextSibling);
    }
    if (el.accountsAddCancel && el.accountsAddCancel.parentNode) {
      el.accountsAddTestHint = make('span', 'accounts-test-hint', ADD_TEST_HINT_MSG);
      el.accountsAddTestHint.hidden = true;
      el.accountsAddCancel.parentNode.insertBefore(el.accountsAddTestHint, el.accountsAddCancel);
    }

    if (el.accountsSwitchMsg && el.accountsSwitchMsg.parentNode) {
      el.accountsSwitchHint = make('p', 'accounts-switch-hint');
      el.accountsSwitchHint.id = 'accounts-switch-hint';
      el.accountsSwitchHint.hidden = true;
      el.accountsSwitchMsg.parentNode.insertBefore(el.accountsSwitchHint, el.accountsSwitchMsg.nextSibling);
    }

    if (el.confirmText && el.confirmText.parentNode) {
      el.confirmRadioGroup = make('div', 'dialog-radios');
      el.confirmRadioGroup.setAttribute('role', 'radiogroup');
      el.confirmRadioGroup.setAttribute('aria-labelledby', 'confirm-title');
      el.confirmRadioGroup.hidden = true;
      el.confirmText.parentNode.insertBefore(el.confirmRadioGroup, el.confirmText.nextSibling);

      el.confirmCheckRow = make('label', 'dialog-check');
      el.confirmCheckRow.hidden = true;
      el.confirmCheck = document.createElement('input');
      el.confirmCheck.type = 'checkbox';
      el.confirmCheck.checked = true;
      el.confirmCheckText = make('span', '', '');
      el.confirmCheckRow.appendChild(el.confirmCheck);
      el.confirmCheckRow.appendChild(el.confirmCheckText);
      el.confirmText.parentNode.insertBefore(el.confirmCheckRow, el.confirmRadioGroup.nextSibling);
    }

    if (el.homeView) {
      el.homeIdentityBanner = make('button', 'account-banner home-identity-banner');
      el.homeIdentityBanner.type = 'button';
      el.homeIdentityBanner.hidden = true;
      var homeIdentityIc = make('span', 'account-banner-ic');
      homeIdentityIc.appendChild(icon('ti-alert-triangle'));
      el.homeIdentityBanner.appendChild(homeIdentityIc);
      el.homeIdentityText = make('span', 'account-banner-text home-identity-text', '');
      el.homeIdentityBanner.appendChild(el.homeIdentityText);
      var homeIdentityGo = make('span', 'home-identity-go');
      homeIdentityGo.setAttribute('aria-hidden', 'true');
      homeIdentityGo.appendChild(icon('ti-chevron-right'));
      el.homeIdentityBanner.appendChild(homeIdentityGo);
      var homeAnchor = el.status && el.status.parentNode === el.homeView ? el.status : null;
      el.homeView.insertBefore(el.homeIdentityBanner, homeAnchor);

      el.homeWatchdogBanner = make('div', 'home-guard-banner');
      el.homeWatchdogBanner.id = 'home-watchdog-banner';
      el.homeWatchdogBanner.hidden = true;
      el.homeWatchdogText = make('span', '', '');
      el.homeWatchdogBanner.appendChild(el.homeWatchdogText);
      el.homeView.insertBefore(el.homeWatchdogBanner, homeAnchor);
      // PLAN-v3: the IP risk score is out of scope (a score reads like a safety guarantee); no home bar.
    }

    if (el.accountsWorkspace) {
      el.accountsExpCard = make('section', 'accounts-exp-card');
      el.accountsExpCard.hidden = true;
      el.accountsExpCard.setAttribute('aria-labelledby', 'accounts-exp-title');

      var expTitle = make('h3', 'section-title', '实验功能');
      expTitle.id = 'accounts-exp-title';
      el.accountsExpCard.appendChild(expTitle);

      var expRow = make('div', 'accounts-exp-row');
      var expLabel = make('label', 'switch');
      el.accountsExpToggle = document.createElement('input');
      el.accountsExpToggle.type = 'checkbox';
      el.accountsExpToggle.id = 'accounts-desktop-swap';
      expLabel.appendChild(el.accountsExpToggle);
      expLabel.appendChild(make('span', 'switch-track'));
      expLabel.appendChild(make('span', '', '每个账号单独的 Claude Desktop 工作区'));
      expRow.appendChild(expLabel);

      el.accountsExpNote = make('p', 'accounts-exp-note');
      el.accountsExpNote.hidden = true;
      expRow.appendChild(el.accountsExpNote);

      el.accountsExpReason = make('p', 'accounts-exp-reason');
      el.accountsExpReason.hidden = true;
      expRow.appendChild(el.accountsExpReason);

      el.accountsExpCard.appendChild(expRow);
      el.accountsWorkspace.appendChild(el.accountsExpCard);
    }

    updateLog = window.AegLogPanel(el.logPanel, el.logLines, MAX_LOG_LINES);
    codeSessions = window.AegCodeSessions(byId('code-sessions'), send);
    codeConfig = window.AegCodeConfig(byId('code-config'), send);
    codeEnvironment = window.AegCodeEnvironment(byId('code-environment'), send);
    hostHygiene = window.AegHostHygiene(byId('host-hygiene'), send);
    buildMenu();
    bindEvents();
    syncPageFromHash();

    /* 后端确认和旧操作回执在这里单独接收。 */
    if (window.chrome && window.chrome.webview
        && typeof window.chrome.webview.addEventListener === 'function') {
      window.chrome.webview.addEventListener('message', onHostMessage);
    }

    if (window.AegBridge && typeof window.AegBridge.start === 'function') {
      window.AegBridge.start();
    }
  }

  window.AegMain = {
    render: render,
    renderUsage: renderUsage,
    receiveCodeSessionMessage: function (message) {
      if (codeSessions) codeSessions.receive(message);
    },
    receiveCodeConfigMessage: function (message) {
      if (codeConfig) codeConfig.receive(message);
    },
    receiveCodeEnvironmentMessage: function (message) {
      if (codeEnvironment) codeEnvironment.receive(message);
    },
    receiveHostHygieneMessage: function (message) {
      if (hostHygiene) hostHygiene.receive(message);
    },
    syncSharedBanners: syncSharedBanners,
    confirm: showBackendConfirm,
    reply: handleReply
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
}());
