// Regresi keamanan (perbaikan Pertemuan 12): header keamanan HTTP dan batas ukuran body 100 KB.
const { createApp } = require('../src/app');
const { createRepo } = require('../src/repo');
const { createKrsService } = require('../src/krsService');

describe('Regresi keamanan HTTP', () => {
  let server, base;
  beforeAll((done) => {
    server = createApp(createKrsService(createRepo())).listen(0, () => {
      base = `http://localhost:${server.address().port}`;
      done();
    });
  });
  afterAll((done) => {
    server.closeAllConnections();
    server.close(done);
  });

  test('header keamanan terpasang pada halaman /app dan respons API', async () => {
    const resApp = await fetch(`${base}/app`);
    expect(resApp.status).toBe(200);
    expect(resApp.headers.get('x-content-type-options')).toBe('nosniff');
    expect(resApp.headers.get('x-frame-options')).toBe('DENY');
    expect(resApp.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");

    const resApi = await fetch(`${base}/health`);
    expect(resApi.status).toBe(200);
    expect(resApi.headers.get('x-content-type-options')).toBe('nosniff');
  });

  test('request body melebihi 100 KB ditolak dengan HTTP 413', async () => {
    const payloadBesar = JSON.stringify({ nim: 'X'.repeat(150 * 1024), kodeMk: 'TI701' });
    const res = await fetch(`${base}/krs`, { method: 'POST', body: payloadBesar });
    expect(res.status).toBe(413);
    expect(await res.json()).toEqual({ error: 'Body terlalu besar' });
  });
});
