// Node's default HTTP server: which requests carrying JWTs does it accept?
import http from 'node:http';
import fs from 'node:fs';
const dir = process.argv[2];
const tok = n => fs.readFileSync(`${dir}/${n}.jwt`, 'utf8');
const srv = http.createServer((req, res) => res.end('ok')).listen(0, '127.0.0.1', async () => {
  const port = srv.address().port;
  const send = headers => new Promise(resolve => {
    const r = http.request({ port, host: '127.0.0.1', headers }, res => { res.resume(); resolve(res.statusCode); });
    r.on('error', e => resolve(e.code)); r.end();
  });
  console.log(`node ${process.version}, default maxHeaderSize = ${http.maxHeaderSize} bytes`);
  for (const alg of ['ES256', 'RS256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
    const t = tok(alg);
    const row = [];
    for (const n of [1, 2, 3, 4, 5]) {
      // n tokens: one as a Bearer header, the rest as cookies (access, ID, refresh ...)
      const cookies = Array.from({ length: n - 1 }, (_, i) => `t${i}=${t}`).join('; ');
      const h = { authorization: `Bearer ${t}` };
      if (cookies) h.cookie = cookies;
      const bytes = Object.entries(h).reduce((a, [k, v]) => a + k.length + 2 + v.length + 2, 0);
      row.push(`${n} tok ${bytes}B -> ${await send(h)}`);
    }
    console.log(alg.padEnd(10), row.join(' | '));
  }
  srv.close();
});
