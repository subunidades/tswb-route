'use strict';
const byId = (id) => document.getElementById(id);
const show = (status, preview = '') => {
  byId('status').textContent = status;
  byId('preview').textContent = preview;
};

createTswb({ locateFile: (name) => new URL(name, document.scripts[0].src).href }).then((tswb) => {
  const verify = (box, sig, key) => {
    const r = tswb.decode(box, key, sig);
    if (r.error !== 'ok') return show(`Rejected: ${r.error}`);
    show(`Verified. Kind ${r.kind}, ${r.payload.length} bytes.`,
         new TextDecoder().decode(r.payload.subarray(0, 500)));
  };

  const download = async (name) => {
    const res = await fetch(`sample/${name}`);
    if (!res.ok) throw new Error(`could not load ${name}`);
    return new Uint8Array(await res.arrayBuffer());
  };
  const sample = async (tamper) => {
    show('Checking…');
    const [box, sig, key] = await Promise.all(['zstd.tswb', 'zstd.sig', 'public.bin'].map(download));
    if (tamper) box[8] ^= 1; // change one bit of the signed header
    verify(box, sig, key);
  };

  const chosen = async (id, max) => {
    const file = byId(id).files[0];
    if (!file) throw new Error('choose all three files');
    if (file.size > max) throw new Error(`${file.name} is too large`);
    return new Uint8Array(await file.arrayBuffer());
  };
  const own = async () => {
    show('Checking…');
    verify(await chosen('box', 16 * 1024 * 1024 + 60), await chosen('sig', 4627),
           await chosen('key', 2592));
  };

  for (const [id, action] of [['sample', () => sample(false)], ['tamper', () => sample(true)], ['verify', own]]) {
    byId(id).disabled = false;
    byId(id).addEventListener('click', () => action().catch((e) => show(`Error: ${e.message}`)));
  }
  show('Ready.');
}).catch(() => show('The decoder could not load.'));
