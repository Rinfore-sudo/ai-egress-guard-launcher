  var originalGroups = groups;
  var usedNames = {};
  originalGroups.forEach(function(g) { usedNames[g.name] = true; });
  allNames.forEach(function(n) { usedNames[n] = true; });
  var renamed = {};
  originalGroups.forEach(function(g) {
    if (typeof g.name !== 'string' || g.name.indexOf('AEG-') !== 0) return;
    var old = g.name, name = old + '-SUB', n = 2;
    while (usedNames[name]) name = old + '-SUB-' + n++;
    delete usedNames[old]; usedNames[name] = true; renamed[old] = name; g.name = name;
  });
  function rename(s) { return Object.prototype.hasOwnProperty.call(renamed, s) ? renamed[s] : s; }
  originalGroups.forEach(function(g) {
    if (Array.isArray(g.proxies)) g.proxies = g.proxies.map(rename);
    if (typeof g['dialer-proxy'] === 'string') g['dialer-proxy'] = rename(g['dialer-proxy']);
  });
  (config.proxies || []).forEach(function(p) { if (typeof p['dialer-proxy'] === 'string') p['dialer-proxy'] = rename(p['dialer-proxy']); });
  var wrappers = {}, wrapperGroups = [], unwrapped = 0;
  function fnv(value) {
    var h = 2166136261;
    function add(b) { h = Math.imul(h ^ b, 16777619); }
    for (var i = 0; i < value.length; i++) {
      var c = value.charCodeAt(i);
      if (c >= 55296 && c <= 56319) {
        var next = value.charCodeAt(i + 1);
        if (next >= 56320 && next <= 57343) { c = 65536 + ((c - 55296) << 10) + next - 56320; i++; }
        else c = 65533;
      } else if (c >= 56320 && c <= 57343) c = 65533;
      if (c < 128) add(c);
      else if (c < 2048) { add(192 | (c >> 6)); add(128 | (c & 63)); }
      else if (c < 65536) { add(224 | (c >> 12)); add(128 | ((c >> 6) & 63)); add(128 | (c & 63)); }
      else { add(240 | (c >> 18)); add(128 | ((c >> 12) & 63)); add(128 | ((c >> 6) & 63)); add(128 | (c & 63)); }
    }
    return ('00000000' + (h >>> 0).toString(16)).slice(-8);
  }
  function wrap(target) {
    target = rename(target);
    if (['REJECT', 'REJECT-DROP', 'PASS'].indexOf(target) >= 0) return target;
    if (!Object.prototype.hasOwnProperty.call(wrappers, target)) {
      var name = 'AEG-W-' + fnv(target);
      if (usedNames[name]) throw new Error('AEG wrapper name collision');
      usedNames[name] = true; wrappers[target] = name;
      wrapperGroups.push({name:name, type:'select', proxies:[target, 'AEG-GENERAL']});
    }
    return wrappers[target];
  }
  function splitRule(s) {
    var result = [], depth = 0, start = 0;
    for (var i = 0; i < s.length; i++) {
      if (s[i] === '(') depth++;
      if (s[i] === ')' && --depth < 0) return null;
      if (s[i] === ',' && depth === 0) { result.push(s.slice(start, i)); start = i + 1; }
    }
    if (depth !== 0) return null;
    result.push(s.slice(start)); return result;
  }
  var knownRule = /^(DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD|DOMAIN-REGEX|GEOSITE|IP-CIDR|IP-CIDR6|IP-SUFFIX|IP-ASN|GEOIP|SRC-GEOIP|SRC-IP-ASN|SRC-IP-CIDR|SRC-IP-SUFFIX|SRC-PORT|DST-PORT|IN-PORT|IN-TYPE|IN-USER|IN-NAME|PROCESS-PATH|PROCESS-PATH-REGEX|PROCESS-NAME|PROCESS-NAME-REGEX|UID|NETWORK|DSCP|RULE-SET|AND|OR|NOT)$/;
  function rewrite(rule) {
    if (typeof rule !== 'string') { unwrapped++; return rule; }
    var parts = splitRule(rule); if (!parts) { unwrapped++; return rule; }
    var type = parts[0].trim().toUpperCase();
    if (type === 'SUB-RULE' && parts.length === 3) return rule;
    var index = type === 'MATCH' ? 1 : knownRule.test(type) ? 2 : -1;
    if (index < 0 || parts.length <= index || !parts[index].trim()) { unwrapped++; return rule; }
    parts[index] = wrap(parts[index].trim()); return parts.join(',');
  }
  var inputRules = Array.isArray(config.rules) ? config.rules : [];
  var hasMatch = inputRules.some(function(r) { var p = typeof r === 'string' ? splitRule(r) : null; return p && p.length >= 2 && p[0].trim().toUpperCase() === 'MATCH'; });
  var outputRules = inputRules.map(rewrite);
  var subs = config['sub-rules'];
  if (subs && typeof subs === 'object') Object.keys(subs).forEach(function(k) { if (Array.isArray(subs[k])) subs[k] = subs[k].map(rewrite); });
  if (!hasMatch) outputRules.push('MATCH,' + wrap('DIRECT'));
  config.rules = (typeof aegProtectedPrefixRules !== 'undefined' ? aegProtectedPrefixRules : []).concat(rejectRules, [aegToolsRule], outputRules);
  config['aeg-unwrapped-rules'] = unwrapped;
  config['proxy-groups'] = [aegPinned, aegProtected, aegGeneral, aegProbe, aegTools].concat(wrapperGroups, originalGroups);
