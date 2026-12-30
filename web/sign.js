'use strict';
// Passkey (ES256 or RS256, standard WebAuthn) approval of a recording. Everything runs on this device.
(() => {
  const $ = (id) => document.getElementById(id);
  const say = (text) => { $('sign-status').textContent = text; };
  const utf8 = (s) => new TextEncoder().encode(s);
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  const sha = async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));
  const join = (a, b) => { const out = new Uint8Array(a.length + b.length); out.set(a); out.set(b, a.length); return out; };
  const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const challengeFor = async (audio) => sha(join(utf8('tswb-voice-v1\0'), new Uint8Array(await audio.arrayBuffer())));
  const fingerprint = async (key) => [...(await sha(unb64(key))).slice(0, 8)].map((v) => v.toString(16).padStart(2, '0')).join(' ');

  const saved = () => { try { return JSON.parse(localStorage.getItem('tswb-passkey')); } catch { return null; } };
  const link = (id, name, data) => {
    const a = $(id);
    if (a.href) URL.revokeObjectURL(a.href);
    a.href = URL.createObjectURL(new Blob([JSON.stringify(data)], { type: 'application/json' }));
    a.download = name;
    a.hidden = false;
  };
  const showKey = async () => {
    const me = saved();
    if (!me) return;
    link('save-key', 'passkey-public.json', { publicKey: me.publicKey, alg: me.alg });
    $('fingerprint').textContent = `Your key: ${await fingerprint(me.publicKey)}`;
  };

  const create = async () => {
    if (saved() && !confirm('Replace the passkey saved for this page? Keep the old public key file to check old recordings.')) return;
    const cred = await navigator.credentials.create({ publicKey: {
      rp: { name: 'TSWB test page' },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'voice signer', displayName: 'Voice signer' },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
    } });
    localStorage.setItem('tswb-passkey', JSON.stringify({ id: b64(cred.rawId), publicKey: b64(cred.response.getPublicKey()), alg: cred.response.getPublicKeyAlgorithm() }));
    await showKey();
    say('Passkey created. Save your public key file.');
  };

  const approve = async () => {
    const me = saved(), audio = window.currentClip;
    if (!me) return say('Create a passkey first.');
    if (!audio) return say('Record something first.');
    const cred = await navigator.credentials.get({ publicKey: {
      challenge: await challengeFor(audio),
      allowCredentials: [{ type: 'public-key', id: unb64(me.id) }],
      userVerification: 'required',
    } });
    const r = cred.response;
    link('save-signature', 'voice.sig.json', {
      authenticatorData: b64(r.authenticatorData), clientDataJSON: b64(r.clientDataJSON), signature: b64(r.signature),
    });
    say('Approved. Save both the recording and the signature.');
  };

  // WebAuthn gives a DER signature; Web Crypto wants r and s, 32 bytes each.
  const rawSignature = (der) => {
    const out = new Uint8Array(64);
    let at = 2;
    for (const end of [32, 64]) {
      if (der[at] !== 2) throw new Error('bad signature');
      const next = at + 2 + der[at + 1];
      let n = der.subarray(at + 2, next);
      while (n.length > 32 && n[0] === 0) n = n.subarray(1);
      out.set(n, end - n.length);
      at = next;
    }
    return out;
  };

  // The trusted key is the chosen file or this device's own, never one sent with the signature.
  const check = async (audio, proof, { publicKey, alg }) => {
    const client = unb64(proof.clientDataJSON), auth = unb64(proof.authenticatorData);
    const info = JSON.parse(new TextDecoder().decode(client));
    if (info.type !== 'webauthn.get' || info.origin !== location.origin || info.crossOrigin === true) return false;
    if (info.challenge !== b64(await challengeFor(audio))) return false;
    if (!same(auth.subarray(0, 32), await sha(utf8(location.hostname)))) return false;
    if ((auth[32] & 0x05) !== 0x05) return false; // user present and verified
    const rsa = alg === -257;
    const scheme = rsa ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } : { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
    const key = await crypto.subtle.importKey('spki', unb64(publicKey), scheme, false, ['verify']);
    const signature = unb64(proof.signature);
    return crypto.subtle.verify(scheme, key, rsa ? signature : rawSignature(signature), join(auth, await sha(client)));
  };

  const verify = async () => {
    const audio = $('check-audio').files[0], proof = $('check-sig').files[0], keyFile = $('check-key').files[0];
    if (!audio || !proof) return say('Choose the recording and its signature.');
    if (audio.size > 1 << 20 || proof.size > 16384 || keyFile?.size > 4096) return say('A file is too large.');
    const key = keyFile ? JSON.parse(await keyFile.text()) : saved();
    if (!key) return say('Choose the signer’s public key file.');
    const ok = await check(audio, JSON.parse(await proof.text()), key);
    say(ok ? `Verified: approved with key ${await fingerprint(key.publicKey)}.` : 'Rejected: the files do not match.');
  };

  for (const [id, action] of [['create', create], ['approve', approve], ['check', verify]]) {
    $(id).addEventListener('click', () => action().catch(() => say('That did not work, or it was cancelled.')));
  }
  // A new or re-trimmed clip makes the old signature stale.
  document.addEventListener('clipchange', () => { $('save-signature').hidden = true; say(''); });
  showKey();
})();
