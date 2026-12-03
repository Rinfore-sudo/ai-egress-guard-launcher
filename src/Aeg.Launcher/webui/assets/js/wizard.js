(function () {
  'use strict';

  var PAGE_STEPS = { check: 1, line: 2, protect: 3, working: 3, failed: 3, login: 4 };
  var PRIMARY_LABELS = {
    check: '继续',
    line: '用这条线路',
    protect: '开启保护',
    login: '完成，打开 Claude 网页'
  };
  var DEFAULT_NOTES = {
    check: '到目前为止没有改动你的电脑',
    line: '到目前为止没有改动你的电脑',
    protect: '点"开启保护"后才会请求授权',
    working: '正在开启保护，请不要关闭窗口',
    failed: '刚才的操作已经停止，你的电脑没有被改动',
    login: '保护已开启 · 随时可在主界面解除'
  };

  var el = {};
  var state = {
    view: null,
    page: 'check',
    step: 1,
    chooserOpen: false,
    rendered: false,
    pending: [],
    chooser: {
      built: false,
      region: '',
      max: 5,
      order: [],
      baseOrder: [],
      lines: [],
      rows: Object.create(null),
      signature: '',
      regionsSignature: ''
    }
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

  function icon(name, extra) {
    var node = document.createElement('i');
    node.className = 'ti ' + name + (extra ? ' ' + extra : '');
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

  function numberOrZero(value) {
    var number = Number(value);
    return isFinite(number) && number > 0 ? Math.floor(number) : 0;
  }

  function pageName(view) {
    var name = view && typeof view === 'object' ? view.step : '';
    return typeof name === 'string' && Object.prototype.hasOwnProperty.call(PAGE_STEPS, name)
      ? name
      : 'check';
  }

  function defaultNote(name) {
    return Object.prototype.hasOwnProperty.call(DEFAULT_NOTES, name)
      ? DEFAULT_NOTES[name]
      : DEFAULT_NOTES.check;
  }

  function setSteps(step) {
    Array.prototype.forEach.call(el.steps, function (item) {
      var number = Number(item.getAttribute('data-step'));
      var done = number < step;
      var current = number === step;
      item.classList.toggle('done', done);
      item.classList.toggle('cur', current);
      if (current) {
        item.setAttribute('aria-current', 'step');
      } else {
        item.removeAttribute('aria-current');
      }
    });
  }

  function hideAllPages() {
    Object.keys(el.pages).forEach(function (name) {
      el.pages[name].hidden = true;
    });
  }

  function setStatus(kind, text) {
    if (!el.statusBar) {
      return;
    }
    el.statusBar.hidden = !kind;
    el.statusBar.classList.toggle('error', kind === 'error');
    el.statusBusy.hidden = kind !== 'busy';
    el.statusWarn.hidden = kind !== 'error';
    el.statusText.textContent = text || '';
  }

  function showNoticeText(message) {
    if (!el.notice || typeof message !== 'string' || !message) {
      return;
    }
    /* W49: the same failure is already in the status bar. */
    if (el.statusBar && !el.statusBar.hidden && el.statusText.textContent === message) {
      return;
    }
    el.notice.textContent = message;
    el.notice.hidden = false;
  }

  /* bridge 在命令被后端拒绝（ok:false）时调用：退回这一步本地改动，再显示后端提示。 */
  function onCommandFailed(message) {
    if (state.pending.length > 0) {
      state.pending.shift();
      state.chooser.order = orderWithPending(state.chooser.baseOrder);
      applySelection();
    }
    showNoticeText(message);
  }

  function hideNotice() {
    if (!el.notice) {
      return;
    }
    el.notice.hidden = true;
    el.notice.textContent = '';
  }

  function issueIcon(code) {
    if (code === 'NEED_CLOSE_DESKTOP') {
      return icon('ti-device-desktop');
    }
    if (code === 'TIME_SKEW' || code === 'CLOCK_SKEW') {
      return icon('ti-clock-exclamation');
    }
    return icon('ti-alert-triangle');
  }

  function sourceIcon(id) {
    if (id === 'verge' || id.indexOf('app-') === 0) {
      return 'ti-download';
    }
    if (id === 'subscription') {
      return 'ti-link';
    }
    if (id === 'file') {
      return 'ti-file-import';
    }
    return 'ti-route';
  }

  function isCheckRunning(view) {
    var check = view && view.check && typeof view.check === 'object' ? view.check : {};
    if (check.running === true) {
      return true;
    }
    return textOf(view && view.note).replace(/^\s+/, '').indexOf('正在') === 0;
  }

  // Older backends sent no level: treat those rows as blocking, as before.
  function isBlockingIssue(issue) {
    var level = textOf(issue && issue.level);
    return level === '' || level === 'block';
  }

  function checkIsBlocked(view) {
    var check = view && view.check && typeof view.check === 'object' ? view.check : {};
    if (check.blocked === true) {
      return true;
    }
    if (check.blocked === false) {
      return false;
    }
    var issues = Array.isArray(check.issues) ? check.issues : [];
    var i;
    for (i = 0; i < issues.length; i += 1) {
      if (issues[i] && typeof issues[i] === 'object' && isBlockingIssue(issues[i])) {
        return true;
      }
    }
    return false;
  }

  function renderCheck(check, running) {
    var data = check && typeof check === 'object' ? check : {};
    var issues = Array.isArray(data.issues) ? data.issues : [];
    var count = 0;
    var blocks = 0;
    var okCount = numberOrZero(data.okCount);
    var i;

    // "block" stops the wizard until it is dealt with; anything else is a hint that never does.
    for (i = 0; i < issues.length; i += 1) {
      if (issues[i] && typeof issues[i] === 'object') {
        count += 1;
        if (isBlockingIssue(issues[i])) {
          blocks += 1;
        }
      }
    }

    if (running) {
      el.checkTitle.textContent = '正在检查电脑……';
      el.checkLead.textContent = '检查完成后就能继续。';
    } else if (blocks > 0) {
      el.checkTitle.textContent = '有 ' + blocks + ' 件事要先处理';
      el.checkLead.textContent = '按下面的说明处理好，再点「重新检查」。到目前为止，你的电脑没有被改动。';
    } else {
      el.checkTitle.textContent = '电脑检查通过';
      el.checkLead.textContent = count > 0
        ? '可以继续下一步。下面的提示不影响使用。'
        : '没有发现需要处理的问题，可以继续下一步。';
    }

    clear(el.issueList);
    if (count === 0) {
      el.issueList.hidden = true;
    } else {
      el.issueList.hidden = false;
      issues.forEach(function (issue) {
        if (!issue || typeof issue !== 'object') {
          return;
        }
        var code = textOf(issue.code);
        var row = make('div', 'issue');
        var iconBox = make('span', 'ic');
        iconBox.appendChild(issueIcon(code));
        row.appendChild(iconBox);

        var body = make('div', 'grow');
        body.appendChild(make('p', 't', (isBlockingIssue(issue) ? '' : '提示：') + textOf(issue.title)));
        body.appendChild(make('p', 'd', textOf(issue.detail)));
        row.appendChild(body);

        // A button only when Aegis can actually do something about it. There used to be a
        // "处理" button on every row that could only answer "handle it yourself".
        var fixLabel = textOf(issue.fixLabel).trim();
        if (fixLabel) {
          var button = make('button', 'btn', fixLabel);
          button.type = 'button';
          button.addEventListener('click', function () {
            AegBridge.send('fixIssue', { code: code });
          });
          row.appendChild(button);
        }
        el.issueList.appendChild(row);
      });
    }

    el.checkOkText.textContent = '另外 ' + okCount + ' 项检查都正常';
    el.checkOk.hidden = okCount === 0;
  }

  function latencyValue(value) {
    if (value === null || value === undefined || value === '') {
      return null;
    }
    var number = Number(value);
    return isFinite(number) ? number : null;
  }

  /* 列表顺序只按延迟：null 最后，同延迟按名字。勾选状态不参与排序。 */
  function compareLines(left, right) {
    var a = latencyValue(left.latencyMs);
    var b = latencyValue(right.latencyMs);
    if (a === null && b !== null) {
      return 1;
    }
    if (b === null && a !== null) {
      return -1;
    }
    if (a !== null && b !== null && a !== b) {
      return a - b;
    }
    if (left.name < right.name) {
      return -1;
    }
    if (left.name > right.name) {
      return 1;
    }
    return 0;
  }

  function normalizeLines(lines) {
    var out = [];
    (Array.isArray(lines) ? lines : []).forEach(function (item) {
      if (!item || typeof item !== 'object') {
        return;
      }
      var name = textOf(item.name);
      if (!name) {
        return;
      }
      var order = Number(item.order);
      out.push({
        name: name,
        latencyMs: latencyValue(item.latencyMs),
        asn: textOf(item.asn),
        org: textOf(item.org),
        chosen: item.chosen === true,
        order: isFinite(order) && order > 0 ? order : null
      });
    });
    out.sort(compareLines);
    return out;
  }

  function linesSignature(lines) {
    return lines.map(function (line) {
      return [line.name, line.latencyMs === null ? '-' : line.latencyMs, line.asn, line.org].join('\u0001');
    }).join('\u0002');
  }

  function orderFromLines(lines) {
    return lines.filter(function (line) {
      return line.chosen === true;
    }).sort(function (left, right) {
      var a = left.order === null ? Number.MAX_SAFE_INTEGER : left.order;
      var b = right.order === null ? Number.MAX_SAFE_INTEGER : right.order;
      return a === b ? compareLines(left, right) : a - b;
    }).map(function (line) {
      return line.name;
    });
  }

  function applyPendingOrder(order, action) {
    var next = order.slice();
    if (action.kind === 'toggle') {
      var index = next.indexOf(action.name);
      if (index >= 0) {
        next.splice(index, 1);
      } else {
        next.push(action.name);
      }
    } else if (action.kind === 'move') {
      var current = next.indexOf(action.name);
      var target = current + (action.dir === 'up' ? -1 : 1);
      if (current >= 0 && target >= 0 && target < next.length) {
        var moved = next[current];
        next[current] = next[target];
        next[target] = moved;
      }
    }
    return next;
  }

  /* 以后端最近一次视图为基线，叠加还没被确认的本地操作。 */
  function orderWithPending(baseOrder) {
    var order = baseOrder.slice();
    state.pending.forEach(function (action) {
      if (action.region === state.chooser.region) {
        order = applyPendingOrder(order, action);
      }
    });
    return order;
  }

  function latencyText(value) {
    var latency = latencyValue(value);
    return latency === null ? '未通过' : Math.round(latency) + ' ms';
  }

  function operatorText(line) {
    return [line.asn, line.org].filter(Boolean).join(' ');
  }

  function buildChooserRows(lines) {
    clear(el.chooserLines);
    state.chooser.rows = Object.create(null);
    lines.forEach(function (line) {
      var row = make('div', 'cline');
      row.setAttribute('data-line', line.name);

      var label = make('label', 'cline-check');
      var check = document.createElement('input');
      check.type = 'checkbox';
      check.checked = false;
      check.addEventListener('change', function () {
        toggleLine(line.name);
      });
      label.appendChild(check);
      label.appendChild(make('span', 'sr-only', '选择 ' + line.name));
      row.appendChild(label);

      var nameNode = make('span', 'cline-name', line.name);
      nameNode.title = line.name;
      row.appendChild(nameNode);

      var badge = make('span', 'cline-badge');
      badge.hidden = true;
      row.appendChild(badge);

      var meta = make('span', 'cline-meta');
      var latency = make('span', 'cline-latency', latencyText(line.latencyMs));
      var operator = make('span', 'cline-org', operatorText(line));
      operator.hidden = !operator.textContent;
      meta.appendChild(latency);
      meta.appendChild(operator);
      row.appendChild(meta);

      state.chooser.rows[line.name] = {
        row: row,
        check: check,
        badge: badge,
        latency: latency,
        operator: operator
      };
      el.chooserLines.appendChild(row);
    });
  }

  function ensurePicksEnd() {
    el.chooserPicksList.scrollLeft = el.chooserPicksList.scrollWidth;
  }

  function ensurePickVisible(card) {
    var row = el.chooserPicksList;
    if (!card || !row) {
      return;
    }
    var left = card.offsetLeft;
    var right = left + card.offsetWidth;
    if (left < row.scrollLeft) {
      row.scrollLeft = Math.max(0, left - 4);
    } else if (right > row.scrollLeft + row.clientWidth) {
      row.scrollLeft = right - row.clientWidth + 4;
    }
  }

  /* 用本地已选顺序刷新勾选框、行内徽标、上限和已选顺序栏，不重建线路行。 */
  function applySelection() {
    var order = state.chooser.order;
    var full = state.chooser.max > 0 && order.length >= state.chooser.max;

    Object.keys(state.chooser.rows).forEach(function (name) {
      var row = state.chooser.rows[name];
      var index = order.indexOf(name);
      var chosen = index >= 0;
      row.check.checked = chosen;
      row.check.disabled = !chosen && full;
      row.row.classList.toggle('chosen', chosen);
      if (chosen) {
        row.badge.hidden = false;
        row.badge.textContent = index === 0 ? '主' : '备 ' + index;
        row.badge.classList.toggle('main', index === 0);
      } else {
        row.badge.hidden = true;
        row.badge.textContent = '';
        row.badge.classList.remove('main');
      }
    });

    el.chooserLimit.textContent = full ? '最多 ' + state.chooser.max + ' 条' : '';
    el.chooserLimit.hidden = !full;
    renderPicks();
  }

  function pickButton(name, dir, label, iconName, disabled) {
    var button = make('button', 'icon-btn pick-btn');
    button.type = 'button';
    button.setAttribute('aria-label', label);
    button.appendChild(icon(iconName));
    if (disabled) {
      button.disabled = true;
    }
    button.addEventListener('click', function () {
      moveLine(name, dir);
    });
    return button;
  }

  function capturePicksFocus() {
    var active = document.activeElement;
    if (!active || !el.chooserPicks.contains(active)) {
      return null;
    }
    var card = active;
    while (card && card !== el.chooserPicks && !(card.classList && card.classList.contains('pick-card'))) {
      card = card.parentNode;
    }
    if (!card || card === el.chooserPicks) {
      return null;
    }
    var label = active.getAttribute ? active.getAttribute('aria-label') : '';
    var name = card.getAttribute('data-line');
    return label && name ? { name: name, label: label } : null;
  }

  function restorePicksFocus(target) {
    if (!target || !target.name || el.chooser.hidden) {
      return;
    }
    var cards = el.chooserPicksList.querySelectorAll('.pick-card');
    var i;
    for (i = 0; i < cards.length; i += 1) {
      if (cards[i].getAttribute('data-line') !== target.name) {
        continue;
      }
      var buttons = cards[i].querySelectorAll('button');
      var j;
      for (j = 0; j < buttons.length; j += 1) {
        if (buttons[j].getAttribute('aria-label') === target.label && !buttons[j].disabled) {
          focusNode(buttons[j]);
          ensurePickVisible(cards[i]);
          return;
        }
      }
      /* 移到头 / 尾后原按钮会置灰，焦点落到同一张卡片里仍可用的按钮。 */
      for (j = 0; j < buttons.length; j += 1) {
        if (!buttons[j].disabled) {
          focusNode(buttons[j]);
          ensurePickVisible(cards[i]);
          return;
        }
      }
      return;
    }
  }

  function focusNode(node) {
    try {
      node.focus({ preventScroll: true });
    } catch (error) {
      node.focus();
    }
  }

  function renderPicks() {
    var focus = capturePicksFocus();
    var order = state.chooser.order;
    clear(el.chooserPicksList);

    if (order.length === 0) {
      el.chooserPicksList.appendChild(make('span', 'picks-empty', '还没有选择线路，勾选下面的线路即可'));
    } else {
      order.forEach(function (name, index) {
        var card = make('div', 'pick-card' + (index === 0 ? ' main' : ''));
        card.setAttribute('data-line', name);

        card.appendChild(make('span', 'pick-role', index === 0 ? '主' : '备 ' + index));
        card.appendChild(make('span', 'pick-sep', '·'));
        var nameNode = make('span', 'pick-name', name);
        nameNode.title = name;
        card.appendChild(nameNode);

        var actions = make('span', 'pick-actions');
        actions.appendChild(pickButton(name, 'up', '提前', 'ti-chevron-left', index === 0));
        actions.appendChild(pickButton(name, 'down', '延后', 'ti-chevron-right', index === order.length - 1));
        var remove = make('button', 'icon-btn pick-btn');
        remove.type = 'button';
        remove.setAttribute('aria-label', '移除');
        remove.appendChild(icon('ti-x'));
        remove.addEventListener('click', function () {
          toggleLine(name);
        });
        actions.appendChild(remove);
        card.appendChild(actions);

        el.chooserPicksList.appendChild(card);
      });
    }

    restorePicksFocus(focus);
  }

  /* 先本地生效，再发命令；失败时由 onCommandFailed 以后端视图为基线重算。 */
  function toggleLine(name) {
    var chooser = state.chooser;
    if (!chooser.built) {
      return;
    }
    var index = chooser.order.indexOf(name);
    if (index < 0 && chooser.order.length >= chooser.max) {
      return;
    }
    if (index >= 0) {
      chooser.order.splice(index, 1);
    } else {
      chooser.order.push(name);
    }
    applySelection();
    if (index < 0) {
      ensurePicksEnd();
    }
    state.pending.push({ region: chooser.region, kind: 'toggle', name: name });
    AegBridge.send('toggleLine', { line: name });
  }

  function moveLine(name, dir) {
    var chooser = state.chooser;
    var index = chooser.order.indexOf(name);
    var target = index + (dir === 'up' ? -1 : 1);
    if (index < 0 || target < 0 || target >= chooser.order.length) {
      return;
    }
    var moved = chooser.order[index];
    chooser.order[index] = chooser.order[target];
    chooser.order[target] = moved;
    applySelection();
    state.pending.push({ region: chooser.region, kind: 'move', name: name, dir: dir });
    AegBridge.send('moveLine', { line: name, dir: dir });
  }

  function regionSignature(regions, region) {
    return region + '\u0001' + regions.map(function (item) {
      return [textOf(item.code), textOf(item.name), numberOrZero(item.count)].join('\u0003');
    }).join('\u0002');
  }

  function renderRegions(regions, region) {
    var signature = regionSignature(regions, region);
    if (signature === state.chooser.regionsSignature) {
      return;
    }
    state.chooser.regionsSignature = signature;
    clear(el.chooserRegions);
    regions.forEach(function (item) {
      var code = textOf(item.code);
      var chip = make('button', 'chip', textOf(item.name) + ' ' + numberOrZero(item.count));
      chip.type = 'button';
      var selected = code === region;
      chip.classList.toggle('on', selected);
      chip.setAttribute('aria-pressed', selected ? 'true' : 'false');
      chip.setAttribute('data-region', code);
      chip.addEventListener('click', function () {
        AegBridge.send('selectRegion', { region: code });
      });
      el.chooserRegions.appendChild(chip);
    });
  }

  function resetChooser() {
    state.chooser.built = false;
    state.chooser.region = '';
    state.chooser.max = 5;
    state.chooser.order = [];
    state.chooser.baseOrder = [];
    state.chooser.lines = [];
    state.chooser.rows = Object.create(null);
    state.chooser.signature = '';
    state.chooser.regionsSignature = '';
    clear(el.chooserRegions);
    clear(el.chooserLines);
    clear(el.chooserPicksList);
    el.chooser.hidden = true;
    el.chooserLimit.hidden = true;
    el.chooserLimit.textContent = '';
    el.recChange.setAttribute('aria-expanded', 'false');
    el.recChange.classList.remove('open');
  }

  function renderChooser(chooser) {
    var data = chooser && typeof chooser === 'object' ? chooser : null;
    if (!data) {
      resetChooser();
      return;
    }

    var region = textOf(data.region);
    var regions = (Array.isArray(data.regions) ? data.regions : []).filter(function (item) {
      return item && typeof item === 'object' && textOf(item.code);
    });
    var lines = normalizeLines(data.lines);
    var max = numberOrZero(data.max) || 5;
    var signature = linesSignature(lines);
    var regionChanged = state.chooser.built === true && state.chooser.region !== region;
    if (regionChanged) {
      /* 换地区后旧地区的勾选作废，不再回放。 */
      state.pending = [];
    } else if (state.pending.length > 0) {
      /* 一条命令对应一个新视图；确认最早那条本地改动。 */
      state.pending.shift();
    }
    var rebuild = state.chooser.built !== true || regionChanged || signature !== state.chooser.signature;

    state.chooser.region = region;
    state.chooser.max = max;
    state.chooser.lines = lines;
    state.chooser.signature = signature;
    state.chooser.baseOrder = orderFromLines(lines);
    state.chooser.order = orderWithPending(state.chooser.baseOrder);

    renderRegions(regions, region);

    if (rebuild) {
      var linesScroll = el.chooserLines.scrollTop;
      buildChooserRows(lines);
      el.chooserLines.scrollTop = regionChanged ? 0 : linesScroll;
      state.chooser.built = true;
    }
    applySelection();

    el.chooser.hidden = !state.chooserOpen;
    el.recChange.setAttribute('aria-expanded', state.chooserOpen ? 'true' : 'false');
    el.recChange.classList.toggle('open', state.chooserOpen);
  }

  function renderLine(line) {
    var data = line && typeof line === 'object' ? line : {};
    var sources = Array.isArray(data.sources) ? data.sources : [];

    clear(el.sourceList);
    sources.forEach(function (source) {
      if (!source || typeof source !== 'object') {
        return;
      }
      var option = make('button', 'opt');
      option.type = 'button';
      var selected = source.id === data.selectedSource;
      if (selected) {
        option.classList.add('sel');
      }
      option.setAttribute('aria-pressed', selected ? 'true' : 'false');
      if (source.available === false) {
        option.disabled = true;
      }

      if (source.badge) {
        option.appendChild(make('span', 'badge', textOf(source.badge)));
      }
      option.appendChild(icon(sourceIcon(textOf(source.id)), 'oi'));
      option.appendChild(make('span', 'ot', textOf(source.title)));
      option.appendChild(make('span', 'od', textOf(source.detail)));
      if (source.available === false) {
        option.appendChild(make('span', 'missing', '未找到'));
      }

      option.addEventListener('click', function () {
        AegBridge.send('chooseLineSource', { source: textOf(source.id) });
      });
      el.sourceList.appendChild(option);
    });

    /* W49: progress, "preparing" and the last failure live in the bar above the buttons, so they stay in sight. */
    if (data.testing && typeof data.testing === 'object') {
      var total = numberOrZero(data.testing.total);
      setStatus('busy', total > 0
        ? '正在测试线路 ' + numberOrZero(data.testing.done) + ' / ' + total + '（线路多时要一两分钟）'
        : '正在读取线路…');
    } else if (data.preparing === true) {
      setStatus('busy', '正在准备这条线路…');
    } else if (textOf(data.error)) {
      setStatus('error', textOf(data.error));
    } else {
      setStatus('', '');
    }

    var recommended = data.recommended;
    var recWasHidden = el.recommended.hidden;
    if (recommended && typeof recommended === 'object') {
      el.recommended.hidden = false;
      if (recWasHidden && typeof el.recommended.scrollIntoView === 'function') {
        try { el.recommended.scrollIntoView({ block: 'nearest' }); } catch (error) { el.recommended.scrollIntoView(false); }
      }
      el.recTitle.textContent = '主线路：' + textOf(recommended.name);
      el.recDetail.textContent = textOf(recommended.detail);
      var region = textOf(recommended.region);
      if (region) {
        el.recRegion.hidden = false;
        el.recRegion.textContent = 'Claude 看到的地区：' + region;
      } else {
        el.recRegion.hidden = true;
        el.recRegion.textContent = '';
      }
    } else {
      el.recommended.hidden = true;
      el.recTitle.textContent = '';
      el.recDetail.textContent = '';
      el.recRegion.hidden = true;
      el.recRegion.textContent = '';
    }

    var chooser = data.chooser && typeof data.chooser === 'object' ? data.chooser : null;
    if (!recommended && chooser) {
      /* 勾选被全部取消时推荐卡片隐藏，面板保持展开，否则就选不回来了。 */
      state.chooserOpen = true;
    }
    renderChooser(chooser);
  }

  function progressState(value) {
    return value === 'done' || value === 'running' || value === 'failed'
      ? value
      : 'pending';
  }

  function progressIcon(value) {
    if (value === 'done') {
      return icon('ti-circle-check');
    }
    if (value === 'running') {
      return icon('ti-loader-2', 'spin');
    }
    if (value === 'failed') {
      return icon('ti-circle-x');
    }
    return icon('ti-circle');
  }

  function renderWorking(progress) {
    var data = progress && typeof progress === 'object' ? progress : {};
    var items = Array.isArray(data.items) ? data.items : [];

    clear(el.progressList);
    items.forEach(function (item) {
      if (!item || typeof item !== 'object') {
        return;
      }
      var progressValue = progressState(item.state);
      var row = make('div', 'prog ' + progressValue);
      var iconBox = make('span', 'p-ic');
      iconBox.appendChild(progressIcon(progressValue));
      row.appendChild(iconBox);
      row.appendChild(make('span', 'p-label', textOf(item.label)));
      if (progressValue !== 'pending') {
        row.appendChild(make('span', 'p-sec', '已用 ' + numberOrZero(item.seconds) + ' 秒'));
      }
      el.progressList.appendChild(row);
    });
  }

  function renderFailed(failure) {
    var data = failure && typeof failure === 'object' ? failure : {};
    el.failWhat.textContent = textOf(data.what);
    el.failSafe.textContent = textOf(data.safe);
    el.failAction.textContent = textOf(data.action);
  }

  function hideLoginError() {
    if (!el.loginError) {
      return;
    }
    el.loginError.hidden = true;
    el.loginUrl.removeAttribute('aria-invalid');
  }

  function showLoginError() {
    el.loginError.hidden = false;
    el.loginUrl.setAttribute('aria-invalid', 'true');
    el.loginUrl.focus();
  }

  function openLoginLink() {
    var url = el.loginUrl.value.trim();
    if (url.indexOf('https://claude.ai/') !== 0) {
      showLoginError();
      return;
    }
    hideLoginError();
    AegBridge.send('openLoginLink', { url: url });
  }

  function updateFooter(view, name) {
    var note = textOf(view.note);
    el.noteText.textContent = note || defaultNote(name);

    var label = Object.prototype.hasOwnProperty.call(PRIMARY_LABELS, name)
      ? PRIMARY_LABELS[name]
      : '继续';
    if (name === 'failed') {
      var failure = view.failure && typeof view.failure === 'object' ? view.failure : {};
      label = textOf(failure.actionLabel) || '重试';
    }

    var testing = false;
    if (name === 'line') {
      var line = view.line && typeof view.line === 'object' ? view.line : {};
      testing = line.testing !== null && line.testing !== undefined;
      if (testing) {
        label = '正在测试线路…';
      } else if (line.preparing === true) {
        testing = true;
        label = '正在准备这条线路…';
      }
    }

    var running = name === 'check' && isCheckRunning(view);
    if (running) {
      label = '正在检查…';
    } else if (name === 'check' && checkIsBlocked(view)) {
      // Pressing it runs the check again; "继续" promised something it could not do.
      label = '重新检查';
    }

    el.primary.textContent = label;
    el.primary.disabled = testing || running;
    el.primary.hidden = name === 'working';
    el.back.hidden = !(name === 'line' || name === 'protect');
    el.back.disabled = testing;
    el.secondary.hidden = name !== 'failed';
  }

  function render(view) {
    if (!el.view || !view || typeof view !== 'object') {
      return;
    }

    var name = pageName(view);
    var samePage = state.rendered === true && state.page === name;
    state.view = view;
    state.page = name;
    state.step = PAGE_STEPS[name] || 1;
    if (name !== 'line') {
      state.chooserOpen = false;
      state.pending = [];
    }

    hideNotice();
    if (name !== 'line') {
      setStatus('', '');
    }
    setSteps(state.step);
    hideAllPages();
    if (el.pages[name]) {
      el.pages[name].hidden = false;
    }

    if (name === 'check') {
      renderCheck(view.check, isCheckRunning(view));
    } else if (name === 'line') {
      renderLine(view.line);
    } else if (name === 'working') {
      renderWorking(view.progress);
    } else if (name === 'failed') {
      renderFailed(view.failure);
    } else if (name === 'login') {
      hideLoginError();
    }

    updateFooter(view, name);
    el.loading.hidden = true;
    if (!samePage) {
      el.view.scrollTop = 0;
    }
    state.rendered = true;
  }

  function onPrimary() {
    var view = state.view;
    if (!view) {
      return;
    }

    if (state.page === 'check') {
      if (isCheckRunning(view)) {
        return;
      }
      AegBridge.send('startSetupCheck');
      return;
    }

    if (state.page === 'line') {
      var line = view.line && typeof view.line === 'object' ? view.line : {};
      if ((line.testing !== null && line.testing !== undefined) || line.preparing === true) {
        return;
      }
      var recommended = line.recommended;
      if (!recommended || typeof recommended.name !== 'string' || !recommended.name) {
        setStatus('error', textOf(line.error) || '还没有可用的线路：请先点上面的一个线路来源，等测试完成后再点「用这条线路」。');
        return;
      }
      AegBridge.send('selectLine', { line: recommended.name });
      return;
    }

    if (state.page === 'protect') {
      AegBridge.send('startProtection');
      return;
    }

    if (state.page === 'failed') {
      AegBridge.send('startSetupCheck');
      return;
    }

    if (state.page === 'login') {
      AegBridge.send('openClaudeWeb');
    }
  }

  function onBack() {
    AegBridge.send('wizardBack');
  }

  function onRecChange() {
    var line = state.view && state.view.line;
    if (!line || !line.chooser) {
      return;
    }
    state.chooserOpen = !state.chooserOpen;
    el.chooser.hidden = !state.chooserOpen;
    el.recChange.setAttribute('aria-expanded', state.chooserOpen ? 'true' : 'false');
    el.recChange.classList.toggle('open', state.chooserOpen);
  }

  function bindEvents() {
    el.primary.addEventListener('click', onPrimary);
    el.back.addEventListener('click', onBack);
    el.secondary.addEventListener('click', function () {
      AegBridge.send('copyHelpInfo');
    });
    el.recChange.addEventListener('click', onRecChange);
    el.chooserRetest.addEventListener('click', function () {
      AegBridge.send('retestLines');
    });
    el.loginOpen.addEventListener('click', openLoginLink);
    el.loginUrl.addEventListener('input', hideLoginError);
    el.loginUrl.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') {
        event.preventDefault();
        openLoginLink();
      }
    });
  }

  function init() {
    el = {
      view: byId('view'),
      loading: byId('loading'),
      steps: document.querySelectorAll('#steps .step'),
      pages: {},
      checkTitle: byId('check-title'),
      checkLead: byId('check-lead'),
      issueList: byId('issue-list'),
      checkOk: byId('check-ok'),
      checkOkText: byId('check-ok-text'),
      sourceList: byId('source-list'),
      statusBar: byId('status-bar'),
      statusBusy: byId('status-busy'),
      statusWarn: byId('status-warn'),
      statusText: byId('status-text'),
      recommended: byId('recommended'),
      recTitle: byId('rec-title'),
      recDetail: byId('rec-detail'),
      recRegion: byId('rec-region'),
      recChange: byId('rec-change'),
      chooser: byId('chooser'),
      chooserRegions: byId('chooser-regions'),
      chooserPicks: byId('chooser-picks'),
      chooserPicksList: byId('chooser-picks-list'),
      chooserLines: byId('chooser-lines'),
      chooserLimit: byId('chooser-limit'),
      chooserRetest: byId('chooser-retest'),
      progressList: byId('progress-list'),
      failWhat: byId('fail-what'),
      failSafe: byId('fail-safe'),
      failAction: byId('fail-action'),
      loginUrl: byId('login-url'),
      loginOpen: byId('login-open'),
      loginError: byId('login-error'),
      noteText: byId('note-text'),
      notice: byId('notice'),
      primary: byId('primary'),
      secondary: byId('secondary'),
      back: byId('back')
    };

    Array.prototype.forEach.call(document.querySelectorAll('.page'), function (section) {
      el.pages[section.getAttribute('data-page')] = section;
    });

    bindEvents();

    if (window.AegBridge && typeof window.AegBridge.start === 'function') {
      window.AegBridge.start();
    }
  }

  window.AegWizard = {
    render: render,
    showNotice: onCommandFailed
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
}());
