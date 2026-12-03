const fs = require('fs');
const path = require('path');
const vm = require('vm');
const cp = require('child_process');
const assert = require('assert');
const crypto = require('crypto');
const root = path.resolve(__dirname, '../..');
const tmp = path.join(__dirname, '.tmp');
fs.mkdirSync(tmp, {recursive:true});
const scriptPath = path.join(tmp, 'generated.js');
const dotnet = path.join(process.env.USERPROFILE, '.dotnet', 'dotnet.exe');
const generated = cp.spawnSync(dotnet, [path.join(root, 'tests/Aeg.Tests/bin/Release/net8.0-windows/Aeg.Tests.dll'), '--emit-script', scriptPath], {cwd:root, encoding:'utf8'});
if (generated.status !== 0) throw Error('script generation failed: ' + generated.stderr + generated.stdout);
const context = {}; vm.createContext(context); vm.runInContext(fs.readFileSync(scriptPath, 'utf8'), context);
const base = () => ({proxies:[{name:'PINNED_EGRESS', type:'socks5', server:'example.invalid', port:10001}, {name:'node-b', type:'socks5', server:'example.invalid', port:10002}], 'proxy-groups':[{name:'SELECT',type:'select',proxies:['DIRECT','node-b']}], dns:{nameserver:['tls://1.1.1.1:853'], 'default-nameserver':['tls://1.1.1.1:853']}});
const fixtures = [
  {name:'ordinary', rules:['DOMAIN,example.com,SELECT','IP-CIDR,192.0.2.0/24,DIRECT,no-resolve','MATCH,SELECT']},
  {name:'logical', rules:['AND,((DOMAIN,example.com),(NETWORK,TCP)),SELECT','MATCH,DIRECT']},
  {name:'reject', rules:['DOMAIN,example.com,REJECT','DOMAIN,example.org,PASS','MATCH,DIRECT']},
  {name:'missing-match', rules:['DOMAIN,example.com,DIRECT']},
  {name:'no-rules'},
  {name:'conflict', groups:[{name:'AEG-GENERAL',type:'select',proxies:['DIRECT']},{name:'SELECT',type:'select',proxies:['AEG-GENERAL']}], rules:['DOMAIN,example.com,AEG-GENERAL','MATCH,SELECT']},
  {name:'dns-blacklist', dns:{'fake-ip-filter-mode':'blacklist','fake-ip-filter':['*.local'],nameserver:['1.1.1.1','udp://1.1.1.1','tcp://1.1.1.1','system','dhcp://eth0','https://dns.example/dns-query'], 'nameserver-policy':{'claude.ai':'tls://dns.example','geosite:cn':'tls://dns.example'},'fallback-filter':{geoip:true}},rules:['MATCH,DIRECT']},
  {name:'dns-whitelist', dns:{'fake-ip-filter-mode':'whitelist','fake-ip-filter':['+.claude.ai','example.com']},rules:['MATCH,DIRECT']},
  {name:'dns-rule', dns:{'fake-ip-filter-mode':'rule','fake-ip-filter':['DOMAIN,example.com','example.org']},rules:['MATCH,DIRECT']},
  {name:'provider', provider:true, runtime:true, rules:['MATCH,DIRECT']},
  {name:'provider-missing', provider:true, missing:true, runtime:true, rules:['MATCH,DIRECT']},
  {name:'rule-set', ruleSet:true, rules:['RULE-SET,test,DIRECT','MATCH,DIRECT']},
  {name:'sub-rule', sub:true, rules:['SUB-RULE,(NETWORK,TCP),sub','MATCH,DIRECT']},
  {name:'unicode', unicode:true, rules:['DOMAIN,example.com,中文🙂','DOMAIN,example.org,地区','DOMAIN,example.net,🚀','MATCH,DIRECT']},
  {name:'safe-mode', failure:true, rules:['MATCH,DIRECT']},
  // W43 B1: a subscription key at or below a guarded name (or a parent of it) must not survive next to the refusal.
  {name:'dns-subdomain', dns:{nameserver:['tls://1.1.1.1:853'], 'nameserver-policy':{
    'api.anthropic.com':'tls://dns.example', '+.api.claude.ai':'tls://dns.example', '.claude.com':'tls://dns.example',
    '*.claudeusercontent.com':'tls://dns.example', 'example.org,API.Anthropic.com.':'tls://dns.example', 'Claude.AI':'tls://dns.example',
    'ai':'tls://dns.example', '+.example.net':'tls://dns.example', '*.example.com':'tls://dns.example', 'xclaude.ai':'tls://dns.example',
    'geosite:cn':'tls://dns.example'}}, rules:['MATCH,DIRECT']},
  {name:'dns-whitelist-sub', dns:{'fake-ip-filter-mode':'whitelist','fake-ip-filter':['api.claude.ai','*.anthropic.com','example.com','.claude.com','+.claudeusercontent.com']},rules:['MATCH,DIRECT']},
  // W43 B2: a same-named entry that is not a real proxy, or points back at this machine, is treated as absent.
  {name:'pinned-direct', pinnedAs:{type:'direct'}, rules:['MATCH,DIRECT']},
  {name:'pinned-loopback', pinnedAs:{type:'socks5', server:'127.0.0.1', port:10001}, rules:['MATCH,DIRECT']},
  {name:'provider-direct', provider:true, providerFile:'provider-direct.yaml', runtime:true, rules:['MATCH,DIRECT']},
  // W52: plaintext UDP / system / dhcp in nameserver-policy must be dropped while encrypted / rcode entries stay.
  {name:'dns-policy-plain-udp', dns:{nameserver:['tls://1.1.1.1:853'], 'nameserver-policy':{
    'geosite:cn':['223.5.5.5', '223.5.5.5#DIRECT', 'https://doh.pub/dns-query'],
    'example.plain':'114.114.114.114',
    'example.sys':'system',
    'example.dhcp':'dhcp://eth0',
    'example.refuse':'rcode://refused',
    'example.tls':'tls://dns.example'}}, rules:['MATCH,DIRECT']}
];
const mihomoSource = 'C:\\Program Files\\Clash Verge\\verge-mihomo.exe';
if (!fs.existsSync(mihomoSource)) throw Error('mihomo missing');
const mihomo = path.join(tmp, 'test-mihomo.exe');
fs.copyFileSync(mihomoSource, mihomo);
assert.strictEqual(crypto.createHash('sha256').update(fs.readFileSync(mihomo)).digest('hex'),
  crypto.createHash('sha256').update(fs.readFileSync(mihomoSource)).digest('hex'), 'test core copy hash');
const boa = path.join(__dirname, 'tools', 'boa-0.22.exe');
if (!fs.existsSync(boa) || !fs.existsSync(boa + '.sha256')) { console.error('skipped: Boa executable or checksum missing'); process.exit(1); }
const expectedHash = fs.readFileSync(boa + '.sha256', 'utf8').trim().split(/\s+/)[0].toLowerCase();
if (crypto.createHash('sha256').update(fs.readFileSync(boa)).digest('hex') !== expectedHash) throw Error('Boa SHA-256 mismatch');
// Prototype removal cannot disable Annex B grammar, including HTML comments and block declarations.
const prelude = `
delete globalThis.escape; delete globalThis.unescape;
['__proto__','__defineGetter__','__defineSetter__','__lookupGetter__','__lookupSetter__'].forEach(function(n){ delete Object.prototype[n]; });
['substr','anchor','big','blink','bold','fixed','fontcolor','fontsize','italics','link','small','strike','sub','sup'].forEach(function(n){ delete String.prototype[n]; });
delete RegExp.prototype.compile;
['getYear','setYear','toGMTString'].forEach(function(n){ delete Date.prototype[n]; });
function __verge_log__() {}
var console = Object.freeze({
  log(data){__verge_log__("log",JSON.stringify(data, null, 2))},
  info(data){__verge_log__("info",JSON.stringify(data, null, 2))},
  error(data){__verge_log__("error",JSON.stringify(data, null, 2))},
  debug(data){__verge_log__("debug",JSON.stringify(data, null, 2))},
  warn(data){__verge_log__("warn",JSON.stringify(data, null, 2))},
  table(data){__verge_log__("table",JSON.stringify(data, null, 2))},
});
`;
function runBoa(input, name) {
  const source = fs.readFileSync(scriptPath, 'utf8');
  const binding = 'globalThis.__verge_config__ = ' + JSON.stringify(JSON.stringify(input)) + ';\n';
  const wrapped = `try{\n${source};\nJSON.stringify(main(JSON.parse(globalThis.__verge_config__),'${name}')||'')\n} catch(err) {\n\`__error_flag__ \${err.toString()}\`\n}`;
  const file = path.join(tmp, 'boa-' + name + '.js'); fs.writeFileSync(file, prelude + binding + wrapped);
  const result = cp.spawnSync(boa, [file], {cwd:tmp, encoding:'utf8', timeout:30000, maxBuffer:20*1024*1024});
  if (result.status !== 0) throw Error('Boa failed: ' + result.stderr + (result.error || ''));
  const output = JSON.parse(result.stdout.trim());
  if (output.startsWith('__error_flag__')) throw Error(name + ': ' + output);
  return JSON.parse(output);
}
function oldHash(value) {
  const bytes = unescape(encodeURIComponent(value)); let h = 2166136261;
  for (let i = 0; i < bytes.length; i++) h = Math.imul(h ^ bytes.charCodeAt(i), 16777619);
  return ('00000000' + (h >>> 0).toString(16)).slice(-8);
}
const geodata = path.join(__dirname, 'geodata');
for (const name of ['Country.mmdb','geoip.dat','geosite.dat','ASN.mmdb']) fs.copyFileSync(path.join(geodata,name),path.join(tmp,name));
fs.writeFileSync(path.join(tmp,'provider.yaml'), 'proxies:\n  - name: PINNED_EGRESS\n    type: socks5\n    server: example.invalid\n    port: 10001\n');
fs.writeFileSync(path.join(tmp,'provider-missing.yaml'), 'proxies:\n  - name: other-node\n    type: socks5\n    server: example.invalid\n    port: 10001\n');
fs.writeFileSync(path.join(tmp,'provider-direct.yaml'), 'proxies:\n  - name: PINNED_EGRESS\n    type: direct\n  - name: node-c\n    type: socks5\n    server: example.invalid\n    port: 10004\n');
fs.writeFileSync(path.join(tmp,'rules.yaml'), 'payload:\n  - DOMAIN,example.com\n');
let checked = 0;
let runtimePort = 18901;
// Starts the generated config in an independent core on test ports and returns its group view.
function runtimeGroups(name, out, groups) {
  const runtime = JSON.parse(JSON.stringify(out));
  const base = runtimePort; runtimePort += 20;
  runtime.listeners.forEach((l, i) => l.port = base + i);
  runtime['external-controller'] = '127.0.0.1:' + (base + 10);
  runtime.dns.enable = false;
  const config = path.join(tmp, 'runtime-' + name + '.json'); fs.writeFileSync(config, JSON.stringify(runtime));
  const proc = cp.spawn(mihomo, ['-d',tmp,'-f',config], {cwd:tmp, stdio:'ignore'});
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 3000);
    const result = {};
    for (const group of groups) {
      const controller = cp.spawnSync('curl.exe', ['--noproxy','*','--max-time','3','-fsS','http://127.0.0.1:' + (base + 10) + '/proxies/' + group], {encoding:'utf8',timeout:5000});
      assert.strictEqual(controller.status, 0, name + ': independent mihomo did not start');
      result[group] = JSON.parse(controller.stdout);
    }
    // A leaked DIRECT path would reach this local controller and return 200; no external request is needed.
    const leak = cp.spawnSync('curl.exe', ['--noproxy','', '--max-time','5','-sS','-o','NUL','-w','%{http_code}','-x','http://127.0.0.1:' + base,'http://127.0.0.1:' + (base + 10) + '/version'], {encoding:'utf8',timeout:10000});
    result.leakStatus = leak.stdout.trim();
    return result;
  } finally { proc.kill(); }
}
for (const fixture of fixtures) {
  const input = base();
  if (fixture.rules) input.rules = fixture.rules;
  if (fixture.dns) input.dns = fixture.dns;
  if (fixture.groups) input['proxy-groups'] = fixture.groups;
  if (fixture.provider) { input.proxies = []; input['proxy-groups'] = []; input['proxy-providers'] = {test:{type:'file',path:'./provider.yaml'}}; }
  if (fixture.missing) input['proxy-providers'].test.path = './provider-missing.yaml';
  if (fixture.providerFile) input['proxy-providers'].test.path = './' + fixture.providerFile;
  if (fixture.pinnedAs) input.proxies[0] = Object.assign({name:'PINNED_EGRESS'}, fixture.pinnedAs);
  if (fixture.ruleSet) input['rule-providers'] = {test:{type:'file',behavior:'classical',path:'./rules.yaml'}};
  if (fixture.sub) input['sub-rules'] = {sub:['DOMAIN,example.org,SELECT']};
  if (fixture.unicode) for (const [i,name] of ['中文🙂','地区','🚀'].entries()) input.proxies.push({name, type:'socks5', server:'example.invalid', port:10003+i});
  if (fixture.failure) input.proxies.push({name:'AEG-W-' + oldHash('DIRECT'), type:'socks5', server:'example.invalid', port:10003});
  const original = JSON.parse(JSON.stringify(input));
  const out = context.main(input,'test');
  const boaOut = runBoa(original, fixture.name);
  assert.deepStrictEqual(boaOut, JSON.parse(JSON.stringify(out)), fixture.name + ': Boa differs');
  if (fixture.failure) {
    assert(out['proxy-groups'].some(g => g.name === 'AEG-SAFE-MODE' && g['aeg-error']));
    assert(out['proxy-groups'].some(g => g.name === 'AEG-PROTECTED' && g.proxies.length === 1 && g.proxies[0] === 'REJECT'));
    assert(out.listeners.length === 2 && out.listeners[0].port === 7901 && out.listeners[0].proxy === 'AEG-PROTECTED' && out.listeners[1].port === 7903 && !('proxy' in out.listeners[1]));
    assert(out.rules.slice(0,16).every(r => r.endsWith(',REJECT') || r.endsWith(',REJECT,no-resolve')));
    assert(!('ipv6' in out) && out.dns.ipv6 === false);
    assert(out.dns.enable === true && out.dns['respect-rules'] === false && out.dns['use-hosts'] === false && out.dns['use-system-hosts'] === false);
    const config = path.join(tmp, 'safe-mode.json'); fs.writeFileSync(config, JSON.stringify(boaOut));
    if (fs.existsSync(mihomo)) { const run = cp.spawnSync(mihomo, ['-t','-d',tmp,'-f',config], {cwd:tmp, encoding:'utf8',timeout:30000}); if (run.status !== 0) throw Error('safe-mode mihomo: ' + run.stdout + run.stderr); }
    checked++; console.log('ok ' + fixture.name); continue;
  }
  const first = out.rules.findIndex(r => !r.startsWith('PROCESS-PATH-REGEX,') && !r.startsWith('DOMAIN-SUFFIX,claude.ai,') && !r.endsWith(',REJECT') && !r.endsWith(',REJECT,no-resolve'));
  assert(out.rules.some(r => r === 'DOMAIN-SUFFIX,claude.ai,REJECT'), fixture.name);
  assert(out.rules.slice(0,6).every(r => r.endsWith(',REJECT')), fixture.name);
  assert(out.rules.slice(0,16).every(r => r.endsWith(',REJECT') || r.endsWith(',REJECT,no-resolve')) && out.rules[16] === 'IN-NAME,aeg-tools-in,AEG-TOOLS', fixture.name + ': tools rule must follow safety prefix');
  assert(!('ipv6' in out) && out.dns.ipv6 === false, fixture.name + ': top-level ipv6 must stay Verge-managed while dns.ipv6 is disabled');
  const toolsListener = out.listeners.find(l => l.name === 'aeg-tools-in');
  assert(toolsListener && toolsListener.port === 7903 && toolsListener.listen === '127.0.0.1' && !('proxy' in toolsListener), fixture.name);
  assert(out['proxy-groups'].some(g => g.name === 'AEG-TOOLS' && g.proxies[0] === 'DIRECT'), fixture.name);
  assert(out.rules.some(r => r.startsWith('MATCH,AEG-W-')), fixture.name);
  const wrappers = out['proxy-groups'].filter(g => g.name.startsWith('AEG-W-'));
  assert(wrappers.length > 0 && wrappers.every(g => g.proxies[1] === 'AEG-GENERAL'), fixture.name);
  for (const g of wrappers) assert(g.name === 'AEG-W-' + oldHash(g.proxies[0]), fixture.name + ': FNV mismatch');
  const groupNames = new Set(wrappers.map(g => g.name));
  for (const rule of out.rules.slice(17)) {
    if (rule.startsWith('SUB-RULE,')) continue;
    const match = rule.match(/(?:,)(AEG-W-[0-9a-f]{8})(?:,|$)/);
    if (!rule.endsWith(',REJECT') && !rule.endsWith(',PASS')) assert(match && groupNames.has(match[1]), fixture.name + ': ' + rule);
  }
  if (fixture.name === 'ordinary') assert(out.rules.some(r => r.endsWith(',no-resolve')));
  if (fixture.name === 'logical') assert(out.rules.some(r => r.startsWith('AND,((DOMAIN,example.com),(NETWORK,TCP)),AEG-W-')));
  if (fixture.name === 'conflict') assert(out['proxy-groups'].some(g => g.name === 'AEG-GENERAL-SUB'));
  assert(out.dns.enable === true && out.dns['respect-rules'] === false && out.dns['use-hosts'] === false && out.dns['use-system-hosts'] === false, fixture.name);
  assert(Object.keys(out.dns['nameserver-policy'])[0] === '+.anthropic.com', fixture.name);
  if (fixture.provider) assert(out['proxy-groups'].find(g => g.name === 'AEG-PINNED-EGRESS').use.includes('test') && out['proxy-groups'].find(g => g.name === 'AEG-PINNED-EGRESS').proxies[0] === 'REJECT' && out['proxy-groups'].find(g => g.name === 'AEG-TOOLS').use.includes('test'));
  if (fixture.name === 'dns-whitelist') assert(!out.dns['fake-ip-filter'].includes('+.claude.ai'));
  if (fixture.name === 'dns-rule') assert(out.dns['fake-ip-filter-mode'] === 'blacklist' && !out.dns['fake-ip-filter'].includes('DOMAIN,example.com'));
  if (fixture.name === 'dns-blacklist') assert(out.dns.nameserver.length === 1 && !('claude.ai' in out.dns['nameserver-policy']));
  if (fixture.sub) assert(out['sub-rules'].sub[0].includes('AEG-W-'));
  if (fs.existsSync(mihomo)) {
    const config = path.join(tmp, fixture.name + '.json'); fs.writeFileSync(config, JSON.stringify(out));
    const run = cp.spawnSync(mihomo, ['-t','-d',tmp,'-f',config], {cwd:tmp, encoding:'utf8',timeout:30000});
    if (run.status !== 0) throw Error(fixture.name + ' mihomo validation failed: ' + run.stdout + run.stderr + (run.error || ''));
  }
  if (fixture.name === 'dns-subdomain') {
    const policy = out.dns['nameserver-policy'];
    const keys = Object.keys(policy).filter(k => policy[k] !== 'rcode://refused').sort();
    assert.deepStrictEqual(keys, ['*.example.com','+.example.net','geosite:cn','xclaude.ai'].sort(), fixture.name + ': ' + keys.join(' '));
    for (const d of ['anthropic.com','claude.ai','claude.com','claudeusercontent.com']) assert.strictEqual(policy['+.' + d], 'rcode://refused', fixture.name + ' ' + d);
  }
  if (fixture.name === 'dns-policy-plain-udp') {
    const policy = out.dns['nameserver-policy'];
    assert.deepStrictEqual(policy['geosite:cn'], ['https://doh.pub/dns-query'], fixture.name);
    assert(!('example.plain' in policy) && !('example.sys' in policy) && !('example.dhcp' in policy), fixture.name);
    assert.strictEqual(policy['example.refuse'], 'rcode://refused', fixture.name);
    assert.strictEqual(policy['example.tls'], 'tls://dns.example', fixture.name);
  }
  if (fixture.name === 'dns-whitelist-sub') assert.deepStrictEqual(out.dns['fake-ip-filter'], ['example.com'], fixture.name);
  if (fixture.pinnedAs) {
    const plain = JSON.parse(JSON.stringify(out));
    const pinnedGroup = plain['proxy-groups'].find(g => g.name === 'AEG-PINNED-EGRESS');
    assert.deepStrictEqual(pinnedGroup.proxies, ['REJECT'], fixture.name);
    assert(!('use' in pinnedGroup), fixture.name);
    assert(!out['proxy-groups'].find(g => g.name === 'AEG-PROBE').proxies.includes('PINNED_EGRESS'), fixture.name + ': probe offers a non-proxy');
    assert(out['proxy-groups'].find(g => g.name === 'AEG-PROBE').proxies.includes('node-b'), fixture.name);
  }
  if (fixture.runtime && fs.existsSync(mihomo)) {
    const view = runtimeGroups(fixture.name, out, ['AEG-PINNED-EGRESS', 'AEG-PROBE']);
    const pinnedAll = view['AEG-PINNED-EGRESS'].all, probeAll = view['AEG-PROBE'].all;
    assert.strictEqual(probeAll[0], 'REJECT', fixture.name + ': probe must start on REJECT, got ' + probeAll.join(','));
    assert.strictEqual(view['AEG-PROBE'].now, 'REJECT', fixture.name);
    if (fixture.missing || fixture.providerFile) {
      assert.deepStrictEqual(pinnedAll, ['REJECT'], fixture.name);
      assert.strictEqual(view['AEG-PINNED-EGRESS'].now, 'REJECT', fixture.name);
      assert(view.leakStatus !== '200', fixture.name + ': provider node leaked traffic');
    } else assert.deepStrictEqual(pinnedAll, ['REJECT', 'PINNED_EGRESS'], fixture.name);
    if (fixture.providerFile) {
      assert(!probeAll.includes('PINNED_EGRESS'), fixture.name + ': probe offers a direct provider node');
      assert(probeAll.includes('node-c'), fixture.name);
    }
  }
  checked++; console.log('ok ' + fixture.name);
}

// W43 B2 variants that the core itself would refuse to load (so no -t): the script must still not pin them.
const badPinned = [{type:'DIRECT'}, {type:' Reject '}, {type:'REJECT-DROP'}, {type:'Pass'}, {type:'compatible'}, {type:'dns'}, {},
  {type:'socks5', port:1}, {type:'socks5', server:'', port:1}, {type:'socks5', server:'LOCALHOST.', port:1}, {type:'socks5', server:'x.localhost', port:1},
  {type:'socks5', server:'127.0.0.2', port:1}, {type:'socks5', server:'0.0.0.0', port:1}, {type:'socks5', server:'::1', port:1},
  {type:'socks5', server:'[::1]', port:1}, {type:'socks5', server:'::', port:1}, {type:'socks5', server:'0:0:0:0:0:0:0:1', port:1},
  {type:'socks5', server:'::ffff:127.0.0.1', port:1}, {type:'socks5', server:'::FFFF:7F00:1', port:1}, {type:'socks5', server:'::1%lo', port:1}];
// fe80::1 is link-local, not loopback: it stays (only its zone suffix is stripped before the check).
const goodPinned = [{type:'SOCKS5', server:'example.invalid', port:1}, {type:'ss', server:'127.example.invalid', port:1, cipher:'aes-128-gcm', password:'x'},
  {type:'socks5', server:'10.0.0.1', port:1}, {type:'socks5', server:'::ffff:10.0.0.1', port:1}, {type:'socks5', server:'2001:db8::1', port:1},
  {type:'socks5', server:'fe80::1%lo', port:1}];
for (const [list, expectPinned] of [[badPinned, false], [goodPinned, true]]) {
  for (const [i, entry] of list.entries()) {
    const input = base(); input.rules = ['MATCH,DIRECT'];
    input.proxies[0] = Object.assign({name:'PINNED_EGRESS'}, entry);
    const tag = 'b2-' + (expectPinned ? 'good-' : 'bad-') + i;
    const out = JSON.parse(JSON.stringify(context.main(JSON.parse(JSON.stringify(input)), tag)));
    assert.deepStrictEqual(runBoa(JSON.parse(JSON.stringify(input)), tag), out, tag + ': Boa differs');
    const pinnedGroup = out['proxy-groups'].find(g => g.name === 'AEG-PINNED-EGRESS');
    const probe = out['proxy-groups'].find(g => g.name === 'AEG-PROBE');
    assert.deepStrictEqual(pinnedGroup.proxies, [expectPinned ? 'PINNED_EGRESS' : 'REJECT'], tag + ' ' + JSON.stringify(entry));
    assert.strictEqual(probe.proxies.includes('PINNED_EGRESS'), expectPinned, tag + ' probe ' + JSON.stringify(entry));
    assert(!out['proxy-groups'].some(g => g.name === 'AEG-SAFE-MODE'), tag);
  }
}
checked++; console.log('ok b2-variants (' + (badPinned.length + goodPinned.length) + ')');

// W43 B1: the same judgement, key by key, through Boa as well as Node.
const policyKeys = {
  drop: ['anthropic.com', 'ANTHROPIC.COM.', '+.anthropic.com', '*.anthropic.com', '.anthropic.com', 'api.anthropic.com', 'a.b.api.anthropic.com',
    '+.api.anthropic.com', '*.api.anthropic.com', 'x*y.anthropic.com', 'com', '+.com', '.com', '*.com', 'example.org, api.claude.ai', ' claude.ai ',
    'example.org,claudeusercontent.com', '+.+.claude.com'],
  keep: ['example.com', 'xanthropic.com', 'anthropic.com.example', '*', 'geosite:anthropic', 'rule-set:claude', 'anthropic', 'claude.ai.example.org',
    'example.org,example.net', '*.example.com']
};
{
  const input = base(); input.rules = ['MATCH,DIRECT'];
  const policy = {}; for (const k of policyKeys.drop.concat(policyKeys.keep)) policy[k] = 'tls://dns.example';
  input.dns['nameserver-policy'] = policy;
  input.dns['fake-ip-filter-mode'] = 'whitelist'; input.dns['fake-ip-filter'] = policyKeys.drop.concat(policyKeys.keep);
  const out = JSON.parse(JSON.stringify(context.main(JSON.parse(JSON.stringify(input)), 'b1-keys')));
  assert.deepStrictEqual(runBoa(JSON.parse(JSON.stringify(input)), 'b1-keys'), out, 'b1-keys: Boa differs');
  const kept = Object.keys(out.dns['nameserver-policy']).filter(k => out.dns['nameserver-policy'][k] !== 'rcode://refused');
  assert.deepStrictEqual(kept.sort(), policyKeys.keep.slice().sort(), 'b1 policy keys: ' + kept.join(' | '));
  assert.deepStrictEqual(out.dns['fake-ip-filter'].slice().sort(), policyKeys.keep.slice().sort(), 'b1 whitelist: ' + out.dns['fake-ip-filter'].join(' | '));
  checked++; console.log('ok b1-keys');
}

// B8 per-host route override sample verification (normal unpinned 7901 + safe-mode pinned 7901)
const b8ScriptPath = path.join(tmp, 'generated-b8.js');
const b8Gen = cp.spawnSync(dotnet, [path.join(root, 'tests/Aeg.Tests/bin/Release/net8.0-windows/Aeg.Tests.dll'), '--emit-b8-script', b8ScriptPath], {cwd:root, encoding:'utf8'});
if (b8Gen.status !== 0) throw Error('b8 script generation failed: ' + b8Gen.stderr + b8Gen.stdout);
const b8Ctx = {}; vm.createContext(b8Ctx); vm.runInContext(fs.readFileSync(b8ScriptPath, 'utf8'), b8Ctx);
const runBoaCustom = (scriptFile, input, name) => {
  const source = fs.readFileSync(scriptFile, 'utf8');
  const binding = 'globalThis.__verge_config__ = ' + JSON.stringify(JSON.stringify(input)) + ';\n';
  const wrapped = `try{\n${source};\nJSON.stringify(main(JSON.parse(globalThis.__verge_config__),'${name}')||'')\n} catch(err) {\n\`__error_flag__ \${err.toString()}\`\n}`;
  const file = path.join(tmp, 'boa-' + name + '.js'); fs.writeFileSync(file, prelude + binding + wrapped);
  const result = cp.spawnSync(boa, [file], {cwd:tmp, encoding:'utf8', timeout:30000, maxBuffer:20*1024*1024});
  if (result.status !== 0) throw Error('Boa failed: ' + result.stderr + (result.error || ''));
  const output = JSON.parse(result.stdout.trim());
  if (output.startsWith('__error_flag__')) throw Error(name + ': ' + output);
  return JSON.parse(output);
};
for (const b8Fail of [false, true]) {
  const input = base();
  input.rules = ['DOMAIN,example.com,SELECT', 'MATCH,DIRECT'];
  if (b8Fail) input.proxies.push({name:'AEG-W-' + oldHash('DIRECT'), type:'socks5', server:'example.invalid', port:10003});
  const tag = b8Fail ? 'b8-safe-mode' : 'b8-ordinary';
  const out = b8Ctx.main(JSON.parse(JSON.stringify(input)), tag);
  const boaOut = runBoaCustom(b8ScriptPath, JSON.parse(JSON.stringify(input)), tag);
  assert.deepStrictEqual(boaOut, JSON.parse(JSON.stringify(out)), tag + ': Boa differs');
  if (b8Fail) {
    assert(out.listeners[0].port === 7901 && out.listeners[0].proxy === 'AEG-PROTECTED', tag + ': safe mode must re-pin 7901');
  } else {
    assert(out.listeners[0].port === 7901 && !('proxy' in out.listeners[0]), tag + ': B8 must unpin 7901');
    assert(out.rules.slice(0, 7).every(r => r.startsWith('AND,((IN-NAME,protected-in),(DOMAIN-SUFFIX,') && r.endsWith(')),AEG-PROTECTED')), tag);
    assert(out.rules[7] === 'AND,((IN-NAME,protected-in),(DOMAIN,cdn-tools.example)),AEG-TOOLS', tag);
    assert(out.rules[8] === 'AND,((IN-NAME,protected-in),(DOMAIN,telemetry-drop.example)),REJECT', tag);
    assert(out.rules[9] === 'IN-NAME,protected-in,AEG-PROTECTED', tag);
    assert(out.rules.slice(10, 26).every(r => r.endsWith(',REJECT') || r.endsWith(',REJECT,no-resolve')), tag);
    assert(out.rules[26] === 'IN-NAME,aeg-tools-in,AEG-TOOLS', tag);
  }
  if (fs.existsSync(mihomo)) {
    const cfg = path.join(tmp, tag + '.json'); fs.writeFileSync(cfg, JSON.stringify(out));
    const run = cp.spawnSync(mihomo, ['-t','-d',tmp,'-f',cfg], {cwd:tmp, encoding:'utf8',timeout:30000});
    if (run.status !== 0) throw Error(tag + ' mihomo validation failed: ' + run.stdout + run.stderr + (run.error || ''));
  }
  checked++; console.log('ok ' + tag);
}
console.log('Node samples: ' + checked + '; mihomo: ' + (fs.existsSync(mihomo) ? 'validated' : 'skipped'));
