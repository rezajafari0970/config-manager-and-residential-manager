import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';

const web = new URL('../internal/panel/web/', import.meta.url);
const moduleURL = source => 'data:text/javascript;base64,' + Buffer.from(source).toString('base64');

test('each refresh lists exactly the groups with publishable outputs', async () => {
  const nodes = new Map();
  function element(selector) {
    if (!nodes.has(selector)) nodes.set(selector, {innerHTML: '', textContent: '', hidden: true});
    return nodes.get(selector);
  }
  for (const [section, grid] of [
    ['#datacenter-section', '#datacenter-groups'],
    ['#cdn-section', '#cdn-groups'],
    ['#ipv6-section', '#ipv6-group'],
  ]) element(grid).parentElement = element(section);
  globalThis.document = {querySelector: element, addEventListener() {}};
  const core = moduleURL(await readFile(new URL('core.js', web), 'utf8'));
  const source = await readFile(new URL('datacenter.js', web), 'utf8');
  const {default: Datacenter} = await import(moduleURL(source.replace("'./core.js'", JSON.stringify(core))));
  let snapshot;
  globalThis.fetch = async path => {
    assert.equal(path, '/api/datacenter');
    return Response.json(snapshot);
  };
  const refresh = Datacenter().tasks[0];

  function group(name, xray = 0, native = 0) {
    return {name, ready_count: xray + native, xray_ready: xray, native_ready: native,
      inventory_count: 8, historical_pending: 3, coverage: {queued: 4},
      raw_url: name + '/raw', all_url: name + '/xray', single_url: name + '/next',
      native_url: name + '/native', native_single_url: name + '/native-next'};
  }
  function checkSection(section, grid, names) {
    const html = element(grid).innerHTML;
    assert.deepEqual(Array.from(html.matchAll(/<h4\b[^>]*>([^<]*)<\/h4>/g), m => m[1]), names);
    assert.equal(element(section).hidden, names.length === 0);
  }

  const dc = group('Tempest'), cdn = group('ArvanCloud');
  snapshot = {datacenters: [dc], cdns: [cdn], ipv6: group('IPv6 entry'),
    ipv6_exit: group('IPv6 exit'), exit_summary: {}, feeds: {}, pending: 0, total: 8};
  await refresh();
  checkSection('#datacenter-section', '#datacenter-groups', []);
  checkSection('#cdn-section', '#cdn-groups', []);
  checkSection('#ipv6-section', '#ipv6-group', []);
  assert.equal(element('#network-empty').hidden, false);

  snapshot.ingress_coverage = {total:12, eligible:10, excluded:2, assessed:7, pending:3, metadata_pending:1, retained_assessed:8, retained_pending:4, recent_first_assessments:5};
  await refresh();
  assert.match(element('#network-ingress').textContent, /۱۲ کانفیگ یکتا/);
  assert.match(element('#network-ingress').textContent, /۳ در انتظار اولین بررسی/);
  assert.match(element('#network-ingress').textContent, /۸ مورد بررسی‌شده و ۴ مورد در انتظار اولین بررسی/);
  assert.match(element('#network-ingress').textContent, /۲ خارج از دامنه/);
  assert.match(element('#network-ingress').textContent, /پنج دقیقهٔ اخیر، بررسی اولیهٔ ۵ ورودی یکتا/);
  snapshot.datacenters = [group('Tempest', 0, 1), group('Empty'), group('AWS', 2)];
  snapshot.cdns = [group('ArvanCloud', 1)];
  snapshot.ipv6_exit = group('IPv6 exit', 1);
  await refresh();
  checkSection('#datacenter-section', '#datacenter-groups', ['Tempest', 'AWS']);
  checkSection('#cdn-section', '#cdn-groups', ['ArvanCloud']);
  checkSection('#ipv6-section', '#ipv6-group', ['IPv6 exit']);
  assert.match(element('#datacenter-groups').innerHTML, /href="Tempest\/native"/);
  assert.doesNotMatch(element('#datacenter-groups').innerHTML, /href="Tempest\/(xray|next)"/);
  assert.match(element('#datacenter-groups').innerHTML, /href="AWS\/xray"/);

  assert.equal(element('#network-empty').hidden, true);

  snapshot.datacenters = [dc];
  snapshot.cdns = [cdn];
  snapshot.ipv6 = group('IPv6 entry', 1);
  snapshot.ipv6_exit = group('IPv6 exit');
  await refresh();
  checkSection('#datacenter-section', '#datacenter-groups', []);
  checkSection('#cdn-section', '#cdn-groups', []);
  checkSection('#ipv6-section', '#ipv6-group', ['IPv6 entry']);
  assert.equal(element('#network-empty').hidden, true);

  snapshot.ipv6 = group('IPv6 entry');
  await refresh();
  checkSection('#ipv6-section', '#ipv6-group', []);
  assert.equal(element('#network-empty').hidden, false);
});
