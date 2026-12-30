'use strict';
// Records, trims and levels a short clip entirely on this device. Nothing is uploaded.
(() => {
  const RATE = 16000, MAX_SECONDS = 30; // under 1 MiB as WAV, the API's request limit
  const $ = (id) => document.getElementById(id);
  const say = (text) => { $('voice-status').textContent = text; };
  let recorder, timer, samples, url;

  const wav = (data) => {
    const view = new DataView(new ArrayBuffer(44 + data.length * 2));
    const text = (at, s) => [...s].forEach((c, i) => view.setUint8(at + i, c.charCodeAt(0)));
    text(0, 'RIFF'); view.setUint32(4, 36 + data.length * 2, true); text(8, 'WAVEfmt ');
    view.setUint32(16, 16, true); view.setUint16(20, 1, true); view.setUint16(22, 1, true);
    view.setUint32(24, RATE, true); view.setUint32(28, RATE * 2, true);
    view.setUint16(32, 2, true); view.setUint16(34, 16, true);
    text(36, 'data'); view.setUint32(40, data.length * 2, true);
    data.forEach((v, i) => view.setInt16(44 + i * 2, Math.max(-1, Math.min(1, v)) * 32767, true));
    return new Blob([view], { type: 'audio/wav' });
  };

  const render = () => {
    if (!samples) return;
    const from = Math.floor(samples.length * $('start').value / 100);
    const to = Math.ceil(samples.length * $('end').value / 100);
    if (to <= from) return say('Move the end after the start.');
    let clip = samples.slice(from, to);
    if ($('level').checked) {
      const peak = clip.reduce((m, v) => Math.max(m, Math.abs(v)), 0);
      if (peak > 0) clip = clip.map((v) => v * Math.min(0.9 / peak, 10));
    }
    if (url) URL.revokeObjectURL(url);
    window.currentClip = wav(clip);
    document.dispatchEvent(new Event('clipchange'));
    url = URL.createObjectURL(window.currentClip);
    $('player').src = url;
    $('save').href = url;
    $('result').hidden = false;
    say(`${(clip.length / RATE).toFixed(1)} seconds ready. Listen before you keep it.`);
  };

  const load = async (blob) => {
    const context = new AudioContext();
    const audio = await context.decodeAudioData(await blob.arrayBuffer()).finally(() => context.close());
    const length = Math.min(Math.ceil(audio.duration * RATE), MAX_SECONDS * RATE);
    const offline = new OfflineAudioContext(1, length, RATE); // mono, 16 kHz
    const source = offline.createBufferSource();
    source.buffer = audio;
    source.connect(offline.destination);
    source.start();
    samples = (await offline.startRendering()).getChannelData(0).slice();
    $('start').value = 0;
    $('end').value = 100;
    render();
  };

  const stop = () => { clearTimeout(timer); if (recorder?.state === 'recording') recorder.stop(); };

  const record = async () => {
    if (recorder?.state === 'recording') return stop();
    $('record').disabled = true;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const chunks = [];
      recorder = new MediaRecorder(stream);
      recorder.ondataavailable = (e) => chunks.push(e.data);
      recorder.onstop = () => {
        stream.getTracks().forEach((t) => t.stop()); // turns the microphone off
        $('record').textContent = 'Record';
        load(new Blob(chunks, { type: recorder.mimeType })).catch(() => say('Could not read the recording. Try again.'));
      };
      recorder.start();
      timer = setTimeout(stop, MAX_SECONDS * 1000);
      $('record').textContent = 'Stop';
      $('result').hidden = true;
      window.currentClip = null;
      document.dispatchEvent(new Event('clipchange'));
      say('Recording… up to 30 seconds.');
    } catch {
      say('Microphone unavailable. Allow microphone access and try again.');
    } finally {
      $('record').disabled = false;
    }
  };

  $('record').addEventListener('click', record);
  for (const id of ['start', 'end', 'level']) $(id).addEventListener('change', render);
})();
