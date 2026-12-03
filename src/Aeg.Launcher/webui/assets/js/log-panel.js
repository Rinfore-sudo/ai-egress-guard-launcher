(function () {
  'use strict';

  // 折叠时只保留主界面持有的最新快照，展开后再按需更新节点。
  window.AegLogPanel = function (panel, list, limit) {
    var shown = null;
    return function (raw, opened) {
      if (panel.hidden) return;
      var lines = [];
      if (Array.isArray(raw)) {
        for (var i = raw.length - 1; i >= 0 && lines.length < limit; i--) {
          if (typeof raw[i] === 'string' && raw[i]) lines.push(raw[i]);
        }
        lines.reverse();
      }
      if (shown && lines.length === shown.length && lines.every(function (s, n) { return s === shown[n]; })) {
        if (opened) panel.scrollTop = panel.scrollHeight;
        return;
      }

      // 仅当用户本来在看末尾时自动跟随；阅读旧记录不应被无关刷新拉回底部。
      var follow = opened || panel.scrollHeight - panel.clientHeight - panel.scrollTop <= 2;
      var drop = shown && lines.length ? shown.indexOf(lines[0]) : -1;
      var keep = drop < 0 ? 0 : shown.length - drop;
      if (keep > lines.length || (keep && !shown.slice(drop).every(function (s, n) { return s === lines[n]; }))) keep = 0;
      if (!keep) {
        list.replaceChildren();
      } else {
        for (var n = 0; n < drop; n++) list.firstChild.remove();
      }
      function append(text, className) {
        var row = document.createElement('p');
        row.className = className;
        row.textContent = text;
        list.appendChild(row);
      }
      if (!lines.length) append('暂无记录', 'log-empty');
      for (var j = keep; j < lines.length; j++) append(lines[j], 'log-line');
      shown = lines;
      if (follow) panel.scrollTop = panel.scrollHeight;
    };
  };
}());
