(function () {
  'use strict';

  var REPLY_TIMEOUT_MS = 30000;
  var LAUNCH_TIMEOUT_MS = 90000;
  var dateFormat = new Intl.DateTimeFormat('zh-CN', {
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit'
  });

  function node(tag, className, text) {
    var result = document.createElement(tag);
    if (className) result.className = className;
    if (typeof text === 'string') result.textContent = text;
    return result;
  }

  function label(value, fallback) {
    return typeof value === 'string' && value.trim() ? value : fallback;
  }

  function formatDate(value) {
    var date = typeof value === 'string' ? Date.parse(value) : NaN;
    return Number.isFinite(date) ? dateFormat.format(date) : '—';
  }

  function formatCost(value) {
    if (!Number.isFinite(value) || value < 0) return '—';
    if (value > 0 && value < 0.01) return '低于 US$0.01';
    return 'US$' + value.toFixed(2);
  }

  function action(text, title, handler) {
    var button = node('button', 'btn small', text);
    button.type = 'button';
    button.setAttribute('aria-label', title);
    button.addEventListener('click', handler);
    return button;
  }

  window.AegCodeSessions = function (root, send) {
    var refresh = root.querySelector('#code-sessions-refresh');
    var catalogStatus = root.querySelector('#code-sessions-status');
    var projects = root.querySelector('#code-sessions-projects');
    var filter = root.querySelector('#code-sessions-filter');
    var filterPanel = root.querySelector('#code-sessions-filter-panel');
    var search = root.querySelector('#code-sessions-search');
    var searchStatus = root.querySelector('#code-sessions-search-status');
    var groups = [];
    var launchStatus = root.querySelector('#code-sessions-launch-status');
    var transcript = root.querySelector('#code-sessions-transcript');
    var transcriptTitle = root.querySelector('#code-sessions-transcript-title');
    var transcriptStatus = root.querySelector('#code-sessions-transcript-status');
    var transcriptList = root.querySelector('#code-sessions-messages');
    var close = root.querySelector('#code-sessions-transcript-close');
    var launchButtons = [];
    var pending = Object.create(null);
    var active = false;
    var selected = null;
    var available = window.AegBridge && window.AegBridge.isWebView();

    function clearPending(slot) {
      if (!pending[slot]) return;
      window.clearTimeout(pending[slot].timer);
      delete pending[slot];
    }

    function finish(slot, id) {
      if (typeof id !== 'string' || !pending[slot] || pending[slot].id !== id) return false;
      clearPending(slot);
      return true;
    }

    function begin(slot, kind, args, unavailable, timeout, fail, limit) {
      var id = send(kind, args);
      if (!id) {
        fail(unavailable);
        return;
      }
      pending[slot] = { id: id, timer: window.setTimeout(function () {
        if (finish(slot, id)) fail(timeout);
      }, limit) };
    }

    function catalogBusy(busy) {
      refresh.setAttribute('aria-disabled', available && !busy ? 'false' : 'true');
      projects.setAttribute('aria-busy', busy ? 'true' : 'false');
    }

    function launchBusy(busy) {
      refresh.setAttribute('aria-disabled', available && !busy && !pending.catalog ? 'false' : 'true');
      launchButtons.forEach(function (button) {
        button.setAttribute('aria-disabled', busy ? 'true' : 'false');
      });
    }

    function clearTranscript(returnFocus) {
      var trigger = selected && selected.button;
      clearPending('transcript');
      selected = null;
      transcript.hidden = true;
      transcriptTitle.textContent = '会话正文';
      transcriptStatus.textContent = '';
      transcriptList.setAttribute('aria-busy', 'false');
      transcriptList.replaceChildren();
      root.appendChild(transcript);
      if (trigger) {
        trigger.setAttribute('aria-expanded', 'false');
        if (returnFocus && trigger.isConnected) trigger.focus();
      }
    }

    function showTranscriptError(message) {
      transcriptList.setAttribute('aria-busy', 'false');
      transcriptStatus.textContent = message;
    }

    function readTranscript(session, title, row, button) {
      if (!active || row.hidden) return;
      if (selected && selected.button === button) {
        clearTranscript(true);
        return;
      }
      clearTranscript(false);
      selected = { key: session.key, button: button };
      row.appendChild(transcript);
      button.setAttribute('aria-expanded', 'true');
      transcriptTitle.textContent = title;
      transcriptStatus.textContent = '正在本机读取正文…';
      transcriptList.setAttribute('aria-busy', 'true');
      transcript.hidden = false;
      transcriptTitle.focus();
      begin('transcript', 'getCodeTranscript', { key: session.key },
        '无法连接桌面程序。', '读取正文超时，请关闭后重试。', showTranscriptError, REPLY_TIMEOUT_MS);
    }

    function showLaunch(message) {
      launchBusy(false);
      launchStatus.textContent = message;
    }

    function launch(key) {
      if (!active || pending.launch) return;
      launchBusy(true);
      launchStatus.textContent = '正在检查保护状态并启动终端…';
      begin('launch', 'launchCodeProject', { key: key },
        '无法连接桌面程序。', '尚未收到启动结果。请先检查终端是否已打开，再决定是否重试。', showLaunch, LAUNCH_TIMEOUT_MS);
    }

    function addLaunchButton(parent, key, text, title) {
      var button = action(text, title, function () { launch(key); });
      button.setAttribute('aria-disabled', pending.launch ? 'true' : 'false');
      launchButtons.push(button);
      parent.appendChild(button);
    }

    function applyFilter() {
      // 只比对已显示的项目名和标题，不读正文、请求 ID 或文件。
      var query = search.value.trim().toLowerCase();
      var terms = query ? query.split(/\s+/) : [];
      var visibleProjects = 0;
      var visibleSessions = 0;
      groups.forEach(function (group) {
        var matchesName = terms.every(function (term) { return group.name.indexOf(term) !== -1; });
        var visibleInGroup = 0;
        group.rows.forEach(function (row) {
          var visible = matchesName || terms.every(function (term) { return row.searchText.indexOf(term) !== -1; });
          row.element.hidden = !visible;
          if (visible) visibleInGroup++;
          else if (selected && selected.button === row.button) clearTranscript(false);
        });
        group.element.hidden = !matchesName && visibleInGroup === 0;
        if (!group.element.hidden) visibleProjects++;
        visibleSessions += visibleInGroup;
      });
      searchStatus.textContent = !query ? '' : (visibleProjects
        ? visibleProjects + ' 个项目 · ' + visibleSessions + ' 条会话'
        : '已加载的会话中没有匹配项。');
    }

    function setFilter(open) {
      filterPanel.hidden = !open;
      filter.setAttribute('aria-expanded', open ? 'true' : 'false');
      search.value = '';
      applyFilter();
      if (open) search.focus();
    }

    function resetCatalog() {
      clearTranscript(false);
      launchButtons = [];
      groups = [];
      projects.replaceChildren();
      filter.hidden = true;
      setFilter(false);
    }

    function renderCatalog(value) {
      resetCatalog();
      catalogBusy(false);
      var items = Array.isArray(value.projects) ? value.projects : [];
      var fragment = document.createDocumentFragment();
      items.forEach(function (project) {
        if (!project || typeof project.key !== 'string' || !project.key) return;
        var name = label(project.name, '未命名项目');
        var group = node('section', 'code-sessions-group');
        var filtered = { element: group, name: name.toLowerCase(), rows: [] };
        groups.push(filtered);
        var heading = node('div', 'code-sessions-row-head');
        heading.appendChild(node('h4', 'code-sessions-label', name));
        addLaunchButton(heading, project.key, '项目快启', '快启项目：' + name);
        group.appendChild(heading);
        var list = node('ul', 'code-sessions-list');
        var sessions = Array.isArray(project.sessions) ? project.sessions : [];
        sessions.forEach(function (session) {
          if (!session || typeof session.key !== 'string' || !session.key) return;
          var title = label(session.title, '未命名会话');
          var row = node('li', 'code-sessions-row');
          var details = node('div', 'code-sessions-row-details');
          details.appendChild(node('p', 'code-sessions-label', title));
          var count = Number.isSafeInteger(session.messages) && session.messages >= 0 ? session.messages + ' 条消息' : '消息数 —';
          details.appendChild(node('p', 'code-sessions-meta',
            formatDate(session.updatedAt) + ' · ' + count + ' · 估算 ' + formatCost(session.estimatedCost)));
          var controls = node('div', 'code-sessions-actions');
          var view = action('查看', '查看会话：' + title, function () { readTranscript(session, title, row, view); });
          view.setAttribute('aria-controls', transcript.id);
          view.setAttribute('aria-expanded', 'false');
          controls.appendChild(view);
          addLaunchButton(controls, session.key, '续聊', '续聊会话：' + title);
          var head = node('div', 'code-sessions-row-head');
          head.appendChild(details);
          head.appendChild(controls);
          row.appendChild(head);
          list.appendChild(row);
          filtered.rows.push({ element: row, button: view, searchText: filtered.name + ' ' + title.toLowerCase() });
        });
        if (list.childElementCount) group.appendChild(list);
        else group.appendChild(node('p', 'code-sessions-meta', '此项目没有可显示的会话。'));
        fragment.appendChild(group);
      });
      projects.appendChild(fragment);
      filter.hidden = groups.length === 0;
      refresh.textContent = '刷新会话';
      catalogStatus.textContent = label(value.reason, projects.childElementCount ? '' : '没有可显示的本机会话。');
    }

    function showCatalogError(message) {
      catalogBusy(false);
      catalogStatus.textContent = message;
    }

    function readCatalog() {
      if (!active || !available || pending.catalog || pending.launch) return;
      resetCatalog();
      launchStatus.textContent = '';
      catalogBusy(true);
      catalogStatus.textContent = '正在本机读取会话列表…';
      begin('catalog', 'getCodeSessions', {},
        '无法连接桌面程序。', '读取列表超时，请重试。', showCatalogError, REPLY_TIMEOUT_MS);
    }

    function setActive(value) {
      if (active === value) return;
      active = value;
      if (active) return;
      // 离开即清除选择、正文和请求关联。迟到应答不得重开面板。
      clearPending('catalog');
      clearPending('launch');
      resetCatalog();
      catalogBusy(false);
      refresh.textContent = '加载会话';
      catalogStatus.textContent = available ? '点击后才读取此电脑上的最近会话。' : '浏览器预览不会读取此电脑上的会话。';
      launchStatus.textContent = '';
    }

    function receive(message) {
      if (!active) return;
      if (message.type === 'codeSessions' && finish('catalog', message.requestId)) {
        if (message.view && typeof message.view === 'object') renderCatalog(message.view);
        else showCatalogError('没有收到有效的会话列表。');
      } else if (message.type === 'codeTranscript' && selected && message.view
          && message.view.key === selected.key && finish('transcript', message.requestId)) {
        transcriptList.setAttribute('aria-busy', 'false');
        var rows = Array.isArray(message.view.messages) ? message.view.messages : [];
        var fragment = document.createDocumentFragment();
        rows.forEach(function (record) {
          if (!record || typeof record.text !== 'string') return;
          var row = node('li', 'code-sessions-message');
          var role = record.role === 'assistant' ? 'Claude' : record.role === 'user' ? '你' : '其他';
          row.appendChild(node('strong', 'code-sessions-meta', role));
          row.appendChild(node('p', 'code-sessions-message-text', record.text));
          fragment.appendChild(row);
        });
        transcriptList.appendChild(fragment);
        transcriptStatus.textContent = label(message.view.reason, transcriptList.childElementCount ? '' : '这条会话没有可显示的正文。');
      } else if (message.type === 'reply' && message.reply) {
        var reply = message.reply;
        if (finish('launch', reply.requestId)) {
          showLaunch(label(reply.message, reply.ok === true ? '已请求启动受保护的终端。' : '未能启动受保护的终端。'));
        } else if (reply.ok === false && finish('catalog', reply.requestId)) {
          showCatalogError(label(reply.message, '没能读取会话列表。'));
        } else if (reply.ok === false && finish('transcript', reply.requestId)) {
          showTranscriptError(label(reply.message, '没能读取会话正文。'));
        }
      }
    }

    catalogBusy(false);
    if (!available) catalogStatus.textContent = '浏览器预览不会读取此电脑上的会话。';
    refresh.addEventListener('click', readCatalog);
    filter.addEventListener('click', function () {
      if (active && groups.length) setFilter(filterPanel.hidden);
    });
    search.addEventListener('input', function () {
      if (active && !filterPanel.hidden) applyFilter();
    });
    search.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && !filterPanel.hidden) {
        event.preventDefault();
        event.stopPropagation();
        setFilter(false);
        filter.focus();
      }
    });
    close.addEventListener('click', function () { clearTranscript(true); });
    return { setActive: setActive, receive: receive };
  };
}());
