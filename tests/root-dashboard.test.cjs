const test = require('node:test');
const assert = require('node:assert/strict');
const { createMockServer } = require('./dashboard-mock/server.cjs');

test('mock root endpoints: status, mode, power, ports, storage, docker', async () => {
  const srv = createMockServer();
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  try {
    const base = `http://127.0.0.1:${srv.address().port}`;
    const loginRes = await fetch(`${base}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'demo' }),
    });
    assert.equal(loginRes.status, 200);
    const cookie = loginRes.headers.get('set-cookie').split(';')[0];
    const req = (path, opts = {}) => fetch(`${base}/api/${path}`, {
      ...opts,
      headers: { Cookie: cookie, 'Content-Type': 'application/json', ...(opts.headers || {}) },
    }).then(async r => ({ status: r.status, body: await r.json() }));

    let r = await req('root/status');
    assert.equal(r.status, 200);
    assert.equal(r.body.rootAvailable, true);
    assert.equal(r.body.executionMode, 'full-root');

    r = await req('root/mode', { method: 'POST', body: JSON.stringify({ fullRootMode: false, useChroot: false }) });
    assert.equal(r.body.executionMode, 'proot');

    r = await req('root/system', { method: 'POST', body: JSON.stringify({ cpuGovernor: 'performance', ipForward: true, selinuxPermissive: true }) });
    assert.equal(r.body.system.cpuGovernor, 'performance');
    assert.equal(r.body.system.ipForward, true);
    assert.equal(r.body.system.selinuxMode, 'Permissive');

    r = await req('root/power', { method: 'POST', body: JSON.stringify({ enabled: true, minPct: 45, maxPct: 55, bypassNow: true }) });
    assert.equal(r.body.enabled, true);
    assert.equal(r.body.minPct, 45);
    assert.equal(r.body.maxPct, 55);
    assert.equal(r.body.bypassActive, true);

    r = await req('root/ports', { method: 'POST', body: JSON.stringify({ enabled: true, target: 'caddy' }) });
    assert.equal(r.body.privilegedPortsEnabled, true);

    r = await req('root/storage/mount', { method: 'POST', body: JSON.stringify({ device: '/dev/block/sdf1', name: 'media' }) });
    assert.equal(r.body.devices[0].mountPoint, '/mnt/homedroid-usb/media');

    r = await req('root/storage/unmount', { method: 'POST', body: JSON.stringify({ mountPoint: '/mnt/homedroid-usb/media' }) });
    assert.equal(r.body.devices[0].mountPoint, null);

    r = await req('root/docker', { method: 'POST', body: JSON.stringify({ action: 'toggle', enabled: true }) });
    assert.equal(r.body.enabled, true);
  } finally {
    srv.close();
    srv.closeAllConnections?.();
  }
});
