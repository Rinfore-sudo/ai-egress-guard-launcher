(function () {
  'use strict';

  var PROJECT_PAGE_SIZE = 20;
  var projectPage = 0;
  var projectRange = '';
  var timeFormat = new Intl.DateTimeFormat('zh-CN', {
    month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
  });

  function make(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof text === 'string') node.textContent = text;
    return node;
  }

  function number(value) {
    return Number.isFinite(value) && value >= 0 ? value : 0;
  }

  function total(counts) {
    return number(counts.input) + number(counts.output) + number(counts.cacheCreate) + number(counts.cacheRead);
  }

  function time(value) {
    var when = typeof value === 'string' ? Date.parse(value) : NaN;
    return Number.isFinite(when) ? timeFormat.format(when) : '';
  }

  function block(parent, title, cls) {
    var wrap = make('section', 'usage-subblock ' + cls);
    wrap.appendChild(make('h4', 'usage-subtitle', title));
    parent.appendChild(wrap);
    return wrap;
  }

  function cost(counts, format) {
    var formatted = format(counts.cost);
    if (counts.costComplete === false) {
      return counts.cost > 0 && formatted ? formatted + '（有未定价项）' : '无完整价目';
    }
    return formatted || '—';
  }

  function rolling(parent, value, fmt) {
    var section = block(parent, '最近 5 小时 · 本机用量参考', 'usage-rolling');
    section.appendChild(make('p', 'usage-chart-meta', '按本机记录向前统计实际经过的 5 小时。不是订阅剩余额度，也不是重置时间。'));
    if (!value || !value.totals || typeof value.totals !== 'object') {
      section.appendChild(make('p', 'usage-empty-text', '暂无 5 小时统计。'));
      return;
    }
    var from = time(value.from);
    var to = time(value.to);
    if (from && to) section.appendChild(make('p', 'usage-chart-meta', '本机时间 ' + from + ' 至 ' + to));
    if (value.incomplete === true) {
      section.appendChild(make('p', 'usage-chart-meta', '部分本机记录未纳入统计，数值可能偏低。'));
    }

    var counts = value.totals;
    var grid = make('div', 'usage-stat-grid');
    [
      ['总 Token（含缓存）', fmt.tokens(total(counts))],
      ['输入 + 输出', fmt.tokens(number(counts.input) + number(counts.output))],
      ['回复次数', fmt.count(counts.messages)],
      ['按 API 价估算', cost(counts, fmt.usd)]
    ].forEach(function (pair) {
      var cell = make('div', 'usage-stat-cell');
      cell.appendChild(make('div', 'usage-stat-label', pair[0]));
      cell.appendChild(make('div', 'usage-stat-val', pair[1]));
      grid.appendChild(cell);
    });
    section.appendChild(grid);
  }

  function activity(parent, values, fmt) {
    var section = block(parent, '近 30 天活动热力图', 'usage-activity');
    var days = values.slice(-30).filter(function (entry) {
      return entry && typeof entry.date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(entry.date);
    });
    if (!days.length) {
      section.appendChild(make('p', 'usage-empty-text', '没有可显示的本机日统计。'));
      return;
    }
    section.appendChild(make('p', 'usage-chart-meta', '每格一天，颜色越深代表本机记录的 Token 总量越高（含缓存）。0 表示当天本机统计为零，不代表账号没有使用。'));
    var max = days.reduce(function (peak, entry) { return Math.max(peak, total(entry)); }, 0);
    var grid = make('ul', 'usage-heatmap');
    grid.setAttribute('aria-label', '本机逐日活动，从较早日期到最近日期');
    days.forEach(function (entry) {
      var used = total(entry);
      var level = used && max ? Math.ceil(4 * Math.sqrt(used / max)) : 0;
      var tile = make('li', 'usage-heat-cell usage-heat-level-' + level);
      var text = entry.date + '：' + fmt.count(used) + ' Token（含缓存）';
      tile.title = text;
      var date = make('span', 'usage-heat-date', entry.date.slice(5));
      var amount = make('span', 'usage-heat-count', fmt.tokens(used));
      date.setAttribute('aria-hidden', 'true');
      amount.setAttribute('aria-hidden', 'true');
      tile.appendChild(make('span', 'sr-only', text));
      tile.appendChild(date);
      tile.appendChild(amount);
      grid.appendChild(tile);
    });
    section.appendChild(grid);
  }

  function projects(parent, values, fmt, range) {
    var section = block(parent, '按项目统计', 'usage-projects');
    if (projectRange !== range) {
      projectRange = range;
      projectPage = 0;
    }
    var rows = values.filter(function (project) {
      return project && project.totals && typeof project.totals === 'object';
    });
    if (!rows.length) {
      section.appendChild(make('p', 'usage-empty-text', '当前范围没有可显示的本机项目用量。'));
      return;
    }
    section.appendChild(make('p', 'usage-chart-meta', '与上方所选统计范围一致，只计算本机记录。'));
    var wrap = make('div', 'usage-table-wrap');
    var table = make('table', 'usage-table');
    table.setAttribute('aria-label', '本机每个项目的 Token 和费用估算');
    var heading = make('tr');
    ['项目', '输入', '输出', '缓存写入', '缓存读取', '回复次数', '费用估算'].forEach(function (name) {
      var cell = make('th', '', name);
      cell.scope = 'col';
      heading.appendChild(cell);
    });
    table.createTHead().appendChild(heading);
    var body = table.createTBody();
    var pageCount = Math.ceil(rows.length / PROJECT_PAGE_SIZE);
    var pager = null;
    var pageStatus, previous, next;
    if (pageCount > 1) {
      pager = make('div', 'usage-project-pages');
      previous = make('button', 'btn small', '上一页');
      next = make('button', 'btn small', '下一页');
      previous.type = next.type = 'button';
      previous.addEventListener('click', function () {
        if (projectPage > 0) { projectPage--; renderPage(); }
      });
      next.addEventListener('click', function () {
        if (projectPage + 1 < pageCount) { projectPage++; renderPage(); }
      });
      pageStatus = make('span', 'usage-chart-meta');
      pageStatus.setAttribute('role', 'status');
      pager.append(previous, pageStatus, next);
    }
    function renderPage() {
      projectPage = Math.min(projectPage, pageCount - 1);
      var start = projectPage * PROJECT_PAGE_SIZE;
      var fragment = document.createDocumentFragment();
      rows.slice(start, start + PROJECT_PAGE_SIZE).forEach(function (project) {
        var counts = project.totals;
        var row = make('tr');
        var name = typeof project.name === 'string' && project.name.trim() ? project.name : '未知项目';
        var heading = make('th', 'usage-project-name', name);
        heading.scope = 'row';
        row.appendChild(heading);
        [counts.input, counts.output, counts.cacheCreate, counts.cacheRead].forEach(function (value) {
          row.appendChild(make('td', '', fmt.tokens(value)));
        });
        row.appendChild(make('td', '', fmt.count(counts.messages)));
        row.appendChild(make('td', '', cost(counts, fmt.usd)));
        fragment.appendChild(row);
      });
      body.replaceChildren(fragment);
      if (pager) {
        previous.setAttribute('aria-disabled', projectPage === 0 ? 'true' : 'false');
        next.setAttribute('aria-disabled', projectPage + 1 === pageCount ? 'true' : 'false');
        pageStatus.textContent = '第 ' + (projectPage + 1) + ' / ' + pageCount + ' 页 · 共 ' + rows.length + ' 项';
      }
    }
    renderPage();
    wrap.appendChild(table);
    section.appendChild(wrap);
    if (pager) section.appendChild(pager);
  }

  window.AegUsageInsights = function (parent, value, fmt, range) {
    // 用量增强随现有本机快照更新，不另发探测或轮询。
    if (Object.prototype.hasOwnProperty.call(value, 'rollingFiveHours')) rolling(parent, value.rollingFiveHours, fmt);
    if (Array.isArray(value.activityDays)) activity(parent, value.activityDays, fmt);
    if (Array.isArray(value.projects)) projects(parent, value.projects, fmt, range);
  };
}());
