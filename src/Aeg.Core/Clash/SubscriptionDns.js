  // Clash Verge Rev 2.x 由应用设置接管顶层 ipv6，脚本写入会被丢弃并弹橙色告警；此处仅锁定 dns.ipv6 = false。
  var dns = config.dns && typeof config.dns === 'object' && !Array.isArray(config.dns) ? config.dns : {};
  dns.enable = true; dns.ipv6 = false; dns.listen = aegDnsDefaults.listen;
  dns['respect-rules'] = false; dns['use-hosts'] = false; dns['use-system-hosts'] = false;
  if (!dns['enhanced-mode']) dns['enhanced-mode'] = 'fake-ip';
  function encryptedDns(value) { return typeof value === 'string' && /^(https|tls|quic|h3):\/\//i.test(value); }
  function safePolicyTarget(value) {
    if (typeof value === 'string') return /^rcode:\/\//i.test(value) || encryptedDns(value) ? value : null;
    if (Array.isArray(value)) {
      var kept = value.filter(function(v) { return typeof v === 'string' && (/^rcode:\/\//i.test(v) || encryptedDns(v)); });
      return kept.length ? kept : null;
    }
    return null;
  }
  ['default-nameserver','nameserver','fallback','proxy-server-nameserver','direct-nameserver'].forEach(function(key) {
    var value = (Array.isArray(dns[key]) ? dns[key] : []).filter(encryptedDns);
    if (!value.length && ['default-nameserver','nameserver','proxy-server-nameserver'].indexOf(key) >= 0) value = aegDnsDefaults[key].slice();
    if (value.length || Object.prototype.hasOwnProperty.call(dns, key) || ['default-nameserver','nameserver','proxy-server-nameserver'].indexOf(key) >= 0) dns[key] = value;
  });
  // A subscription key is dropped when it could answer for a guarded name: the name itself, a
  // parent of it, or anything below it ("api.<d>", ".<d>", "*.<d>", "+.<d>"). The core prefers the
  // most specific key, so a child key would otherwise beat the guard's own "+.<d>" refusal.
  // A comma-separated key goes as a whole when any one of its parts matches.
  function blockedDomain(key) {
    if (typeof key !== 'string') return false;
    return key.split(',').some(function(part) {
      var value = part.trim().toLowerCase();
      if (/^(geosite|rule-set):/.test(value)) return false;
      var open = false, again = true;
      while (again) {
        again = false;
        if (value.indexOf('+.') === 0) { value = value.slice(2); open = again = true; }
        else if (value.charAt(0) === '.') { value = value.slice(1); open = again = true; }
      }
      value = value.replace(/\.+$/, '');
      if (!value) return false;
      var labels = value.split('.'), wild = labels.indexOf('*') >= 0;
      return aegDomains.some(function(d) {
        var want = d.toLowerCase().split('.'), n = Math.min(labels.length, want.length);
        for (var i = 1; i <= n; i++) {
          var label = labels[labels.length - i];
          if (label !== '*' && label !== want[want.length - i]) return false;
        }
        // Shorter than the guarded name: a plain parent goes (as before); a "*" pattern of fixed
        // length cannot reach that deep and stays.
        return labels.length >= want.length || open || !wild;
      });
    });
  }
  var priorPolicy = dns['nameserver-policy'] || {}, newPolicy = {};
  aegDomains.forEach(function(d) { newPolicy['+.' + d] = 'rcode://refused'; });
  Object.keys(priorPolicy).forEach(function(k) {
    if (blockedDomain(k)) return;
    var safe = safePolicyTarget(priorPolicy[k]);
    if (safe !== null) newPolicy[k] = safe;
  });
  dns['nameserver-policy'] = newPolicy;
  var mode = dns['fake-ip-filter-mode'] || 'blacklist';
  var filters = Array.isArray(dns['fake-ip-filter']) ? dns['fake-ip-filter'].filter(function(s) { return typeof s === 'string'; }) : [];
  if (mode === 'rule') { filters = aegDnsDefaults['fake-ip-filter'].concat(filters.filter(function(s) { return s.indexOf(',') < 0; })); mode = 'blacklist'; }
  if (mode === 'whitelist') filters = filters.filter(function(s) { return !blockedDomain(s); });
  else aegDomains.forEach(function(d) { if (filters.indexOf('+.' + d) < 0) filters.push('+.' + d); });
  dns['fake-ip-filter-mode'] = mode; dns['fake-ip-filter'] = filters;
  config.dns = dns;
