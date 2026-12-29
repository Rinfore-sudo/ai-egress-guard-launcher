(function () {
  'use strict';

  var USER_KEYS = /^(ANTHROPIC_BASE_URL|ANTHROPIC_API_KEY|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|NPM_CONFIG_REGISTRY|PIP_INDEX_URL|UV_INDEX_URL|GOPROXY|RUSTUP_DIST_SERVER|RUSTUP_UPDATE_ROOT|ELECTRON_MIRROR)$/;

  function text(value, fallback) {
    return typeof value === 'string' && value.trim() ? value : fallback;
  }

  function make(tag, className, value) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof value === 'string') node.textContent = value;
    return node;
  }

  window.AegCodeEnvironment = function (root, send) {
    var scan = root.querySelector('#code-environment-scan');
    var status = root.querySelector('#code-environment-status');
    var list = root.querySelector('#code-environment-items');
    var available = window.AegBridge && typeof window.AegBridge.isWebView === 'function' && window.AegBridge.isWebView();
    var active = false;
    var pending = null;
    var current = false;
    var actions = [];

    function initial() {
      return available ? '点击后才检查已知的 Claude Code 环境变量冲突。' : '浏览器预览不会扫描本机环境。';
    }

    function clearPending() {
      if (pending) window.clearTimeout(pending.timer);
      pending = null;
    }

    function controls() {
      scan.setAttribute('aria-disabled', active && available && !pending ? 'false' : 'true');
      list.setAttribute('aria-busy', pending ? 'true' : 'false');
      actions.forEach(function (button) {
        button.setAttribute('aria-disabled', current && !pending ? 'false' : 'true');
      });
    }

    function begin(kind, args, message) {
      var read = kind === 'getCodeEnvironment';
      if (!active || !available || pending || (!read && !current)) return;
      var id = send(kind, args);
      if (!id) {
        status.textContent = '无法连接桌面程序。';
        return;
      }
      if (read) current = false;
      pending = { id: id, read: read, timer: window.setTimeout(function () {
        if (!pending || pending.id !== id) return;
        clearPending();
        current = false;
        controls();
        status.textContent = read ? '检查超时，请重新扫描。'
          : '尚未收到操作结果。请先检查桌面确认窗口，再重新扫描。';
      }, read ? 30000 : 120000) };
      status.textContent = message;
      controls();
    }

    function action(parent, record, label, kind) {
      var button = make('button', 'btn small', label);
      button.type = 'button';
      button.setAttribute('aria-label', label + ' ' + record.name);
      button.addEventListener('click', function () {
        begin(kind, { key: record.key }, '请在桌面确认窗口中核对操作。');
      });
      parent.appendChild(button);
      actions.push(button);
    }

    function render(view) {
      list.replaceChildren();
      actions = [];
      current = !!view && Array.isArray(view.items);
      if (!current) {
        status.textContent = '没有收到有效的环境检查结果。';
        return;
      }
      view.items.forEach(function (record) {
        if (!record || typeof record.name !== 'string' || !record.name.trim()) return;
        var row = make('li', 'settings-row code-config-row');
        var info = make('div', 'settings-row-info');
        info.appendChild(make('div', 'settings-row-title', record.name));
        var scope = record.scope === 'user' ? '用户级' : record.scope === 'machine' ? '系统级（只读）' : '未知范围（只读）';
        var reason = text(record.reason, '');
        info.appendChild(make('div', 'settings-row-desc', scope + (reason ? ' · ' + reason : '')));
        row.appendChild(info);
        if (record.scope === 'user' && record.key === record.name && USER_KEYS.test(record.key)) {
          var buttons = make('div', 'code-environment-actions');
          if (record.canClear === true) action(buttons, record, '备份并清理…', 'clearCodeEnvironment');
          if (record.canRestore === true) action(buttons, record, '恢复备份…', 'restoreCodeEnvironment');
          if (buttons.childElementCount) row.appendChild(buttons);
        }
        list.appendChild(row);
      });
      scan.textContent = '重新扫描';
      status.textContent = text(view.reason, list.childElementCount ? '已完成本机检查。' : '未发现已知的环境变量冲突或可恢复的备份。');
    }

    function receive(message) {
      if (!active || !pending) return;
      if (message.type === 'codeEnvironment' && pending.read && message.requestId === pending.id) {
        clearPending();
        render(message.view);
        controls();
        return;
      }
      var reply = message.type === 'reply' && message.reply;
      if (!reply || reply.requestId !== pending.id) return;
      var read = pending.read;
      clearPending();
      if (!read && (reply.ok === true || reply.reasonCode === 'stale_generation')) current = false;
      var note = text(reply.message, read ? '未能扫描本机环境。' : (reply.ok === true ? '已完成操作。' : '未能完成操作。'));
      status.textContent = note + (!read && !current ? ' 请重新扫描；若已修改，请重新打开终端和 Claude Code。' : '');
      controls();
    }

    function setActive(value) {
      if (active === value) return;
      active = value;
      if (!active) {
        // 离开后清除清单与操作关联，迟到回执不回填本机信息。
        current = false;
        clearPending();
        actions = [];
        list.replaceChildren();
        scan.textContent = '扫描冲突';
        status.textContent = initial();
      }
      controls();
    }

    scan.addEventListener('click', function () { begin('getCodeEnvironment', {}, '正在扫描已知的本机环境变量…'); });
    status.textContent = initial();
    controls();
    return { setActive: setActive, receive: receive };
  };
}());
