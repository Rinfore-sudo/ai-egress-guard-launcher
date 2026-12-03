(function () {
  'use strict';

  function display(value, fallback) {
    return typeof value === 'string' && value.trim() ? value : fallback;
  }

  function item(tag, className, value) {
    var el = document.createElement(tag);
    if (className) el.className = className;
    if (typeof value === 'string') el.textContent = value;
    return el;
  }

  function scopeText(scope) {
    switch (scope) {
      case 'user': return '用户';
      case 'global': return '全局';
      case 'local': return '本机';
      case 'personal': return '个人';
      case 'project': return '项目';
      case 'desktop': return '桌面版';
      default: return '未知范围';
    }
  }

  function clientText(client) {
    switch (client) {
      case 'code': return 'Claude Code';
      case 'desktop': return 'Claude Desktop';
      default: return '未知客户端';
    }
  }

  function transportText(transport) {
    switch (transport) {
      case 'stdio': return '本地 stdio';
      case 'http': return 'HTTP';
      case 'sse': return 'SSE';
      case 'ws': return 'WebSocket';
      default: return '未知传输';
    }
  }

  window.AegCodeConfig = function (root, send) {
    function byId(suffix) { return root.querySelector('#code-config-' + suffix); }

    var active = false;
    var available = window.AegBridge && typeof window.AegBridge.isWebView === 'function' && window.AegBridge.isWebView();
    var pending = null;
    var loaded = false;
    var inventoryLoaded = false;
    var toggleButtons = [];
    var canRestore = false;
    var applyButtons = [];
    var refresh = byId('refresh');
    var status = byId('status');
    var detail = byId('detail');
    var inventoryStatus = byId('inventory-status');
    var servers = byId('servers');
    var skills = byId('skills');
    var presetStatus = byId('preset-status');
    var presets = byId('presets');
    var form = byId('save-form');
    var name = byId('name');
    var save = byId('save');
    var restore = byId('restore');

    function controls() {
      var busy = !!pending;
      var writable = active && available && loaded && !busy;
      var inventoryWritable = active && available && inventoryLoaded && !busy;
      toggleButtons.forEach(function (button) {
        button.setAttribute('aria-disabled', inventoryWritable ? 'false' : 'true');
      });
      refresh.setAttribute('aria-disabled', active && available && !busy ? 'false' : 'true');
      detail.setAttribute('aria-busy', busy ? 'true' : 'false');
      name.disabled = !writable;
      save.setAttribute('aria-disabled', writable ? 'false' : 'true');
      restore.setAttribute('aria-disabled', writable && canRestore ? 'false' : 'true');
      applyButtons.forEach(function (button) {
        button.setAttribute('aria-disabled', writable ? 'false' : 'true');
      });
    }

    function clearPending() {
      if (pending) window.clearTimeout(pending.timer);
      pending = null;
    }

    function begin(kind, args, progress) {
      var id = send(kind, args);
      if (!id) {
        status.textContent = '无法连接桌面程序。';
        return;
      }

      var read = kind === 'getCodeConfig';
      if (read) loaded = inventoryLoaded = false;
      pending = { id: id, read: read, kind: kind, timer: window.setTimeout(function () {
        if (!pending || pending.id !== id) return;
        clearPending();
        if (!read) loaded = inventoryLoaded = false;
        controls();
        status.textContent = read ? '读取超时，请刷新重试。'
          : '尚未收到操作结果。请先检查桌面确认窗口和本机状态，再刷新列表。';
      }, read ? 30000 : 120000) };
      controls();
      status.textContent = progress;
    }

    function canToggle(record, isMcp) {
      if (record.canToggle !== true || typeof record.enabled !== 'boolean' || typeof record.key !== 'string') return false;
      // 页面只转发后端分发的短键。受管理、非标准桌面及未知项保留只读。
      return isMcp
        ? record.client === 'desktop' && record.scope === 'local' && record.transport === 'stdio' && /^m-[a-f0-9]{32}$/.test(record.key)
        : record.scope === 'personal' && /^s-[a-f0-9]{32}$/.test(record.key);
    }

    function toggle(row, record, visibleName, isMcp) {
      var text = isMcp ? (record.enabled ? '停用…' : '启用…') : (record.enabled ? '隐藏…' : '恢复…');
      var button = item('button', 'btn small code-config-toggle', text);
      button.type = 'button';
      button.setAttribute('aria-label', text + ' ' + visibleName);
      button.addEventListener('click', function () {
        if (!active || !available || !inventoryLoaded || pending) return;
        begin('setCodeConfigItem', { key: record.key, enabled: String(!record.enabled) },
          '请在桌面确认窗口中核对配置变更。');
      });
      row.appendChild(button);
      toggleButtons.push(button);
    }

    function showInventory(value) {
      inventoryStatus.textContent = display(value.reason, '');
      toggleButtons = [];
      servers.replaceChildren();
      skills.replaceChildren();

      (Array.isArray(value.servers) ? value.servers : []).forEach(function (record) {
        if (!record || typeof record.name !== 'string') return;
        var row = item('li', 'settings-row code-config-row');
        var label = item('div', 'settings-row-info');
        var visibleName = display(record.name, '未命名服务器');
        var writable = canToggle(record, true);
        label.appendChild(item('div', 'settings-row-title', visibleName));
        label.appendChild(item('div', 'settings-row-desc',
          clientText(record.client) + ' · ' + scopeText(record.scope) + ' · ' + transportText(record.transport)
          + (writable ? (record.enabled ? ' · 配置启用' : ' · 配置停用') : ' · 只读')));
        row.appendChild(label);
        if (record.external === true) row.appendChild(item('span', 'code-config-badge', '外部网络'));
        if (writable) toggle(row, record, visibleName, true);
        servers.appendChild(row);
      });
      (Array.isArray(value.skills) ? value.skills : []).forEach(function (record) {
        if (!record || typeof record.name !== 'string') return;
        var row = item('li', 'settings-row code-config-row');
        var label = item('div', 'settings-row-info');
        var visibleName = display(record.name, '未命名 Skill');
        var writable = canToggle(record, false);
        label.appendChild(item('div', 'settings-row-title', visibleName));
        label.appendChild(item('div', 'settings-row-desc', scopeText(record.scope)
          + (writable ? (record.enabled ? ' · 显示' : ' · 已隐藏') : ' · 只读')));
        row.appendChild(label);
        if (writable) toggle(row, record, visibleName, false);
        skills.appendChild(row);
      });
      if (!servers.childElementCount) servers.appendChild(item('li', 'settings-row-desc', '没有可显示的 MCP 服务器。'));
      if (!skills.childElementCount) skills.appendChild(item('li', 'settings-row-desc', '没有可显示的 Skills。'));
    }

    function write(kind, args, progress) {
      if (active && available && loaded && !pending) begin(kind, args, progress);
    }

    function showPresets(value) {
      presets.replaceChildren();
      applyButtons = [];
      canRestore = value.canRestore === true;
      restore.title = canRestore ? '' : '没有可恢复的备份';
      (Array.isArray(value.items) ? value.items : []).forEach(function (record) {
        if (!record || typeof record.id !== 'string' || !/^[a-f0-9]{32}$/.test(record.id)) return;
        var presetName = display(record.name, '未命名预设');
        var row = item('li', 'settings-row code-config-row');
        row.appendChild(item('span', 'settings-row-info settings-row-title', presetName));
        var button = item('button', 'btn small', '应用…');
        button.type = 'button';
        button.setAttribute('aria-label', '应用预设：' + presetName);
        button.addEventListener('click', function () {
          write('applyCodePreset', { id: record.id }, '请在桌面确认窗口中核对并确认应用。');
        });
        row.appendChild(button);
        presets.appendChild(row);
        applyButtons.push(button);
      });
      var empty = presets.childElementCount ? '' : '还没有预设。';
      presetStatus.textContent = display(value.reason, empty);
    }

    function showRead(value) {
      if (!value || typeof value !== 'object') {
        status.textContent = '没有收到有效的配置清单。';
        return;
      }
      inventoryLoaded = !!value.inventory && typeof value.inventory === 'object';
      showInventory(inventoryLoaded ? value.inventory : { reason: '未收到本机清单。' });
      loaded = !!value.presets && typeof value.presets === 'object';
      showPresets(loaded ? value.presets : { reason: '未收到预设列表，请刷新重试。' });
      detail.hidden = false;
      refresh.textContent = '刷新清单';
      status.textContent = '已读取本机清单。';
    }

    function receive(message) {
      if (!active || !pending) return;
      if (message.type === 'codeConfig' && pending.read && message.requestId === pending.id) {
        clearPending();
        showRead(message.view);
        controls();
        return;
      }

      var reply = message.type === 'reply' && message.reply;
      if (!reply || reply.requestId !== pending.id) return;
      var last = pending;
      clearPending();
      var stale = !last.read && (reply.ok === true || reply.reasonCode === 'stale_generation');
      if (stale) loaded = inventoryLoaded = false;
      if (last.kind === 'saveCodePreset' && reply.ok === true) name.value = '';
      var note = display(reply.message, last.read ? '未能读取本机清单。' : (reply.ok === true ? '已完成操作。' : '未能完成配置变更。'));
      status.textContent = note + (stale ? ' 请刷新清单后继续。' : '');
      controls();
    }

    function initialNote() {
      return available ? '点击后才读取本机 MCP、Skills 和预设。' : '浏览器预览不会读取本机配置。';
    }

    function setActive(value) {
      if (active === value) return;
      active = value;
      if (!active) {
        // 切页时清除本机清单、输入和请求关联；迟到回执不更改页面。
        clearPending();
        loaded = inventoryLoaded = canRestore = false;
        toggleButtons = [];
        detail.hidden = true;
        servers.replaceChildren();
        skills.replaceChildren();
        presets.replaceChildren();
        presetStatus.textContent = inventoryStatus.textContent = '';
        name.value = '';
        applyButtons = [];
        refresh.textContent = '读取清单';
        status.textContent = initialNote();
      }
      controls();
    }

    refresh.addEventListener('click', function () {
      if (!active || !available || pending) return;
      begin('getCodeConfig', {}, '正在读取本机清单…');
    });

    form.addEventListener('submit', function (event) {
      event.preventDefault();
      if (!active || !available || !loaded || pending) return;
      var value = name.value.trim();
      if (!value || value.length > 40 || /[\u0000-\u001f\u007f-\u009f]/.test(value)) {
        status.textContent = '请输入 1–40 个字符的预设名称，不要使用控制字符。';
        name.focus();
        return;
      }
      write('saveCodePreset', { name: value }, '正在保存当前全局 CLAUDE.md 为预设…');
    });

    restore.addEventListener('click', function () {
      if (canRestore) write('restoreCodePreset', {}, '请在桌面确认窗口中核对并确认恢复。');
    });

    status.textContent = initialNote();
    controls();
    return { setActive: setActive, receive: receive };
  };
}());
