// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 David (Corey) Herrera
/**
 * tswarm_ui.js — loads tswarm_ui.wasm with elimgui's Canvas2D renderer (FontAtlas, Renderer, installInput, resize
 * from elimgui.js) and adds the API bridge: the wasm import tsw_ui_http becomes a fetch to the same origin with the
 * token from the page link (#token=...), which is then dropped from the address bar. No inline script (the daemon's
 * Content-Security-Policy forbids it).
 */
'use strict';

(function () {
  const params = new URLSearchParams(location.hash.slice(1));
  const token = params.get('token') || '';
  const autotest = params.get('autotest') || '';
  if (location.hash) history.replaceState(null, '', location.pathname);

  let instance = null;
  const memory = () => new Uint8Array(instance.exports.memory.buffer);
  const readText = (pointer) => {
    const bytes = memory();
    let end = pointer;
    while (bytes[end]) end++;
    return new TextDecoder().decode(bytes.subarray(pointer, end));
  };
  const writeBytes = (pointer, bytes) => memory().set(bytes, pointer);

  async function http(requestId, methodPointer, pathPointer, bodyPointer) {
    const method = readText(methodPointer), path = readText(pathPointer), body = readText(bodyPointer);
    let status = 0, reply = new Uint8Array(0);
    try {
      const headers = { Authorization: 'Bearer ' + token };
      if (method === 'POST') headers['Content-Type'] = 'application/json';
      const response = await fetch(path, { method, headers, body: method === 'POST' ? body : undefined,
                                           cache: 'no-store', credentials: 'omit' });
      status = response.status;
      reply = new Uint8Array(await response.arrayBuffer());
    } catch (error) { /* status 0: the daemon did not answer */ }
    const pointer = instance.exports.tsw_ui_reply_buffer(reply.length);
    if (!pointer) { status = 0; reply = new Uint8Array(0); }
    else writeBytes(pointer, reply);
    instance.exports.tsw_ui_reply(requestId, status, reply.length);
  }

  async function start() {
    const canvas = document.getElementById('canvas');
    const context = canvas.getContext('2d');
    const imports = {
      env: {
        tsw_ui_http: (id, method, path, body) => { http(id, method, path, body); },
        eli_host_set_clipboard: (pointer) => {
          try { if (navigator.clipboard) navigator.clipboard.writeText(readText(pointer)); } catch (error) { /* best effort */ }
        }
      }
    };
    const bytes = await (await fetch('tswarm_ui.wasm')).arrayBuffer();
    instance = (await WebAssembly.instantiate(bytes, imports)).instance;
    const exports = instance.exports;
    exports.tsw_ui_start(token ? 1 : 0);
    const platform = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
    exports.eli_set_mac_os_behaviors(/Mac|iPhone|iPad|iPod/i.test(platform) ? 1 : 0);
    if (autotest) {
      const encoded = new TextEncoder().encode(autotest);
      writeBytes(exports.tsw_ui_autotest_buffer(), encoded);
      exports.tsw_ui_autotest_start(encoded.length);
    }
    const atlas = new FontAtlas(exports);
    const renderer = new Renderer(exports, context, atlas);
    let size = resize(canvas, context, exports);
    window.addEventListener('resize', () => { size = resize(canvas, context, exports); });
    installInput(exports, canvas);
    let last = performance.now();
    function loop(now) {
      exports.frame((now - last) / 1000);
      last = now;
      context.clearRect(0, 0, size.cssW, size.cssH);
      renderer.render();
      if (autotest) document.title = 'TensorSwarm autotest ' + ['failed', 'running', 'done'][exports.tsw_ui_autotest_result() + 1];
      requestAnimationFrame(loop);
    }
    requestAnimationFrame(loop);
  }

  start().catch((error) => {
    document.body.textContent = 'TensorSwarm UI failed to load: ' + error;
  });
})();
