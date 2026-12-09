// Header budget on Node's default HTTP/1.1 and HTTP/2 servers.
import http from 'node:http';
import http2 from 'node:http2';
import fs from 'node:fs';
const dir = process.argv[2];
const tok = n => fs.readFileSync(`${dir}/${n}.jwt`, 'utf8');

// What Chrome sends on a same-site page load, without cookies.
const browser = {
  'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36',
  accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
  'accept-encoding': 'gzip, deflate, br, zstd',
  'accept-language': 'en-GB,en;q=0.9',
  'sec-ch-ua': '"Chromium";v="156", "Not A(Brand";v="24"',
  'sec-ch-ua-mobile': '?0',
  'sec-ch-ua-platform': '"Linux"',
  'sec-fetch-dest': 'document',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-site': 'same-origin',
  'upgrade-insecure-requests': '1',
  referer: 'https://app.example.com/orders/2026/12',
};
const bytes = h => Object.entries(h).reduce((a, [k, v]) => a + k.length + 2 + v.length + 2, 0);
// access token as Bearer, ID and refresh tokens as cookies
const three = (...ts) => ({ authorization: `Bearer ${ts[0]}`, cookie: ts.slice(1).map((t, i) => `t${i}=${t}`).join('; ') });

const h1 = http.createServer((req, res) => res.end('ok'));
await new Promise(r => h1.listen(0, '127.0.0.1', r));
const send1 = headers => new Promise(resolve => {
  const r = http.request({ port: h1.address().port, host: '127.0.0.1', headers }, res => { res.resume(); resolve(res.statusCode); });
  r.on('error', e => resolve(e.code)); r.end();
});

console.log(`node ${process.version}, HTTP/1.1 default maxHeaderSize = ${http.maxHeaderSize} bytes`);
console.log('\n## Control: a signed token and a string of the same length');
for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
  const t = tok(alg), x = 'x'.repeat(t.length);
  const row = [];
  for (const n of [3, 4, 5]) {
    const a = three(...Array(n).fill(t)), b = three(...Array(n).fill(x));
    const [sa, sb] = [await send1(a), await send1(b)];
    if (sa !== sb) { console.error(`${alg}: token ${sa} but filler ${sb}`); process.exitCode = 1; }
    row.push(`${n} x ${t.length}B: token ${sa}, filler ${sb}`);
  }
  console.log(alg.padEnd(10), row.join(' | '));
}

console.log(`\n## Access, ID and refresh tokens together, alone and with ordinary browser headers (${bytes(browser)} B)`);
for (const alg of ['ES256', 'RS256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
  const h = three(tok(alg), tok(alg), tok(alg));
  const all = { ...browser, ...h };
  console.log(alg.padEnd(10), `tokens ${bytes(h)}B -> ${await send1(h)} | with browser headers ${bytes(all)}B -> ${await send1(all)}`);
}

console.log('\n## Overlap: each of the three tokens carried twice, classical and post-quantum');
for (const [c, p] of [['ES256', 'ML-DSA-44'], ['RS256', 'ML-DSA-44'], ['ES256', 'ML-DSA-65'], ['RS256', 'ML-DSA-65']]) {
  const pq = three(tok(p), tok(p), tok(p));
  const both = { authorization: `Bearer ${tok(p)}`, 'x-authorization-classical': `Bearer ${tok(c)}`, cookie: [tok(p), tok(p), tok(c), tok(c)].map((t, i) => `t${i}=${t}`).join('; ') };
  console.log(`${c} + ${p}`.padEnd(20), `${p} only ${bytes(pq)}B -> ${await send1(pq)} | both ${bytes(both)}B -> ${await send1(both)} | both with browser headers ${bytes({ ...browser, ...both })}B -> ${await send1({ ...browser, ...both })}`);
}
h1.close();

const h2 = http2.createServer((req, res) => res.end('ok'));
await new Promise(r => h2.listen(0, '127.0.0.1', r));
const client = () => http2.connect(`http://127.0.0.1:${h2.address().port}`);
const send2 = headers => new Promise(resolve => {
  const c = client();
  c.on('error', e => resolve(e.code));
  const r = c.request({ ':path': '/', ...headers });
  r.on('response', h => { r.resume(); resolve(h[':status']); c.close(); });
  r.on('error', e => { resolve(e.code); c.destroy(); });
  r.on('close', () => { resolve('closed'); c.destroy(); });
  r.setTimeout(5000, () => { resolve('timeout'); c.destroy(); });
  r.end();
});
console.log(`\n## HTTP/2 (cleartext), default maxHeaderListSize = ${http2.getDefaultSettings().maxHeaderListSize} bytes`);
for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
  const t = tok(alg);
  let n = 1;
  while (n < 40 && await send2(three(...Array(n + 1).fill(t))) === 200) n++;
  const over = three(...Array(n + 1).fill(t));
  console.log(alg.padEnd(10), `largest accepted: ${n} tokens (${bytes(three(...Array(n).fill(t)))}B) | ${n + 1} tokens (${bytes(over)}B) -> ${await send2(over)}`);
}
h2.close();
