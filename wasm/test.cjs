const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const [modulePath, dir] = process.argv.slice(2);
const read = (name) => new Uint8Array(fs.readFileSync(path.join(dir, name)));

require(modulePath)().then((tswb) => {
  const pub = read('public.bin');
  const payload = read('payload.bin');
  for (const name of ['plain', 'zstd']) {
    const box = read(`${name}.tswb`);
    const sig = read(`${name}.sig`);
    const r = tswb.decode(box, pub, sig);
    assert.strictEqual(r.error, 'ok', name);
    assert.strictEqual(r.kind, 7);
    assert.deepStrictEqual(r.payload, payload);

    const badSig = sig.slice();
    badSig[10] ^= 1;
    assert.strictEqual(tswb.decode(box, pub, badSig).error, 'bad_signature');
    const badHeader = box.slice();
    badHeader[8] ^= 1;
    assert.strictEqual(tswb.decode(badHeader, pub, sig).error, 'bad_signature');
    assert.strictEqual(tswb.decode(box.slice(0, -1), pub, sig).error, 'length_mismatch');
  }
  const badBody = read('plain.tswb');
  badBody[badBody.length - 1] ^= 1;
  assert.strictEqual(tswb.decode(badBody, pub, read('plain.sig')).error, 'bad_digest');
  console.log('WASM TESTS PASSED');
}).catch((e) => {
  console.error(e);
  process.exit(1);
});
