(function () {
  'use strict';

  function text(value, fallback) {
    return typeof value === 'string' && value.trim() ? value : fallback;
  }

  function make(tag, className, value) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof value === 'string') node.textContent = value;
    return node;
  }

  function levelLabel(level) {
    if (level === 'high') return '高风险';
    if (level === 'medium') return '提示';
    return '通过';
  }

  function levelClass(level) {
    if (level === 'high') return 'hygiene-badge is-high';
    if (level === 'medium') return 'hygiene-badge is-medium';
    return 'hygiene-badge is-ok';
  }

  window.AegHostHygiene = function (root, send) {
    if (!root) return { setActive: function () {}, receive: function () {} };
    var scan = root.querySelector('#host-hygiene-scan');
    var status = root.querySelector('#host-hygiene-status');
    var list = root.querySelector('#host-hygiene-items');
    var available = window.AegBridge && typeof window.AegBridge.isWebView === 'function' && window.AegBridge.isWebView();
    var active = false;
    var pending = null;
    var current = false;
    var actions = [];

    function initial() {
      return available ? '点击「立即体检」只读检查并存代理、系统代理残留、虚拟网卡、根证书、hosts 与区域/NTP。' : '浏览器预览不会扫描本机环境。';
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

    function begin(kind, message) {
      var read = kind === 'getHostHygiene';
      if (!active || !available || pending || (!read && !current)) return;
      var id = send(kind, {});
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
        status.textContent = read ? '体检超时，请重试。' : '尚未收到操作结果，请先检查桌面确认窗口后再重新体检。';
      }, read ? 30000 : 120000) };
      status.textContent = message;
      controls();
    }

    function action(parent, label, kind) {
      var button = make('button', 'btn small', label);
      button.type = 'button';
      button.addEventListener('click', function () {
        begin(kind, '请在桌面确认窗口中核对操作。');
      });
      parent.appendChild(button);
      actions.push(button);
    }

    function render(view) {
      list.replaceChildren();
      actions = [];
      current = !!view && Array.isArray(view.items);
      if (!current) {
        status.textContent = '没有收到有效的体检结果。';
        return;
      }
      view.items.forEach(function (item) {
        if (!item || typeof item.title !== 'string') return;
        var row = make('li', 'settings-row code-config-row');
        var info = make('div', 'settings-row-info');
        var head = make('div', 'hygiene-item-head');
        head.appendChild(make('span', levelClass(item.level), levelLabel(item.level)));
        head.appendChild(make('span', 'settings-row-title', item.title));
        info.appendChild(head);
        info.appendChild(make('div', 'settings-row-desc', text(item.detail, '')));
        row.appendChild(info);
        if (item.id === 'proxy-remnant' && (item.canClear === true || item.canRestore === true)) {
          var buttons = make('div', 'code-environment-actions');
          if (item.canClear === true) action(buttons, '备份并清除残留…', 'clearHostProxyRemnant');
          if (item.canRestore === true) action(buttons, '恢复备份…', 'restoreHostProxyRemnant');
          if (buttons.childElementCount) row.appendChild(buttons);
        }
        list.appendChild(row);
      });
      scan.textContent = '重新体检';
      status.textContent = text(view.summary, '已完成本机防关联体检。');
    }

    function receive(message) {
      if (!active || !pending) return;
      if (message.type === 'hostHygiene' && pending.read && message.requestId === pending.id) {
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
      var note = text(reply.message, read ? '未能完成本机防关联体检。' : (reply.ok === true ? '已完成操作。' : '未能完成操作。'));
      status.textContent = note + (!read && !current ? ' 请重新体检以刷新状态。' : '');
      controls();
    }

    function setActive(value) {
      if (active === value) return;
      active = value;
      if (!active) {
        current = false;
        clearPending();
        actions = [];
        list.replaceChildren();
        scan.textContent = '立即体检';
        status.textContent = initial();
      }
      controls();
    }

    scan.addEventListener('click', function () { begin('getHostHygiene', '正在检查本机环境卫生与代理残留…'); });
    status.textContent = initial();
    controls();
    return { setActive: setActive, receive: receive };
  };
}());
