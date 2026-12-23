(() => {
  'use strict';

  const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024; // 4 MiB
  const state = {
    token: sessionStorage.getItem('landrop_token') || '',
    authRequired: true,
    sharesPath: '',
    inboxPath: '',
    tasks: [],
  };

  // --- Pure-JS CRC32 & SHA-256 (works over plain HTTP LAN without crypto.subtle) ---
  const CRC32_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      t[i] = c >>> 0;
    }
    return t;
  })();

  function crc32Hex(u8) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < u8.length; i++) {
      c = CRC32_TABLE[(c ^ u8[i]) & 0xFF] ^ (c >>> 8);
    }
    return ((c ^ 0xFFFFFFFF) >>> 0).toString(16).padStart(8, '0');
  }

  const SHA256_K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);

  function sha256Hex(u8) {
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    const h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]);
    const len = u8.length;
    const padLen = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(padLen);
    buf.set(u8);
    buf[len] = 0x80;
    const bitLenHi = Math.floor(len / 0x20000000);
    const bitLenLo = (len << 3) >>> 0;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, bitLenHi, false);
    dv.setUint32(padLen - 4, bitLenLo, false);

    const w = new Uint32Array(64);
    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0;
      h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
      h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0;
      h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
    }
    return Array.from(h).map(v => v.toString(16).padStart(8, '0')).join('');
  }

  async function computeFastFingerprint(file, relPath) {
    const enc = new TextEncoder();
    const header = enc.encode(`${relPath}\n${file.size}\n${file.lastModified || 0}\n`);
    const sampleSize = 65536;
    let head = new Uint8Array(0);
    let tail = new Uint8Array(0);
    if (file.size > 0) {
      const headLen = Math.min(file.size, sampleSize);
      head = new Uint8Array(await file.slice(0, headLen).arrayBuffer());
      if (file.size > sampleSize) {
        const tailLen = Math.min(file.size - sampleSize, sampleSize);
        tail = new Uint8Array(await file.slice(file.size - tailLen, file.size).arrayBuffer());
      }
    }
    const merged = new Uint8Array(header.length + head.length + tail.length);
    merged.set(header, 0);
    merged.set(head, header.length);
    merged.set(tail, header.length + head.length);
    return sha256Hex(merged);
  }

  // --- Helpers ---
  const $ = (sel) => document.querySelector(sel);

  function formatBytes(bytes) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let v = bytes || 0;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
  }

  function escapeHtml(str) {
    return String(str).replace(/[&<>"']/g, m => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 2800);
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (state.token) headers['X-Auth-Token'] = state.token;
    const resp = await fetch(url, { ...options, headers, credentials: 'same-origin' });
    if (resp.status === 401) {
      $('#pin-modal').classList.remove('hidden');
      throw new Error('未认证，请先输入访问码');
    }
    return resp;
  }

  // --- Auth Bootstrap ---
  async function initAuth() {
    const params = new URLSearchParams(window.location.search);
    const urlToken = params.get('t') || params.get('token');
    if (urlToken) {
      const resp = await fetch('/api/auth/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: urlToken }),
        credentials: 'same-origin'
      });
      if (resp.ok) {
        state.token = urlToken;
        sessionStorage.setItem('landrop_token', urlToken);
        window.history.replaceState({}, document.title, window.location.pathname);
      }
    }

    const headers = state.token ? { 'X-Auth-Token': state.token } : {};
    const healthResp = await fetch('/api/health', { headers, credentials: 'same-origin' });
    const health = await healthResp.json();
    state.authRequired = !!health.auth_required;
    $('#host-meta').textContent = `主机: ${health.hostname} · v${health.version}`;

    if (health.auth_required && !health.authenticated) {
      $('#pin-modal').classList.remove('hidden');
      $('#pin-input').focus();
    } else {
      onAuthenticated();
    }
  }

  function onAuthenticated() {
    $('#pin-modal').classList.add('hidden');
    loadFiles('shares', '');
    loadFiles('inbox', '');
    loadPending();
  }

  $('#pin-submit').addEventListener('click', submitPin);
  $('#pin-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') submitPin(); });

  async function submitPin() {
    const pin = $('#pin-input').value.trim();
    $('#pin-error').textContent = '';
    if (!pin) {
      $('#pin-error').textContent = '请输入访问码';
      return;
    }
    const resp = await fetch('/api/auth/pin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin }),
      credentials: 'same-origin'
    });
    const data = await resp.json();
    if (!resp.ok) {
      $('#pin-error').textContent = data.error || '访问码错误';
      return;
    }
    state.token = data.token;
    sessionStorage.setItem('landrop_token', data.token);
    showToast('验证成功');
    onAuthenticated();
  }

  // --- Tabs ---
  document.querySelectorAll('.tab').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      const target = btn.dataset.tab;
      $(`#tab-${target}`).classList.add('active');
      if (target === 'shares') loadFiles('shares', state.sharesPath);
      if (target === 'inbox') loadFiles('inbox', state.inboxPath);
      if (target === 'pending') loadPending();
    });
  });

  // --- QR & NIC Modal ---
  $('#btn-qr').addEventListener('click', async () => {
    $('#qr-modal').classList.remove('hidden');
    $('#nic-list').innerHTML = '<div class="empty-hint">加载网卡信息...</div>';
    try {
      const resp = await apiFetch('/api/network/info');
      const data = await resp.json();
      const pinBanner = $('#modal-pin-banner');
      if (data.auth_required && data.pin) {
        pinBanner.innerHTML = `当前访问码 (PIN)：<strong style="font-size:1.25rem;letter-spacing:3px;color:#60a5fa;">${escapeHtml(data.pin)}</strong>`;
        pinBanner.classList.remove('hidden');
      } else {
        pinBanner.classList.add('hidden');
      }
      if (!data.interfaces || data.interfaces.length === 0) {
        $('#nic-list').innerHTML = '<div class="empty-hint">未检测到可用局域网网卡</div>';
        return;
      }
      $('#nic-list').innerHTML = data.interfaces.map(nic => `
        <div class="nic-card">
          <span class="nic-tag ${nic.kind === 'virtual_lan' ? 'virtual' : ''}">${escapeHtml(nic.tag)}</span>
          <div class="nic-qr">${nic.qr_svg}</div>
          <div class="nic-url">${escapeHtml(nic.url)}</div>
          <div class="task-meta">${escapeHtml(nic.name)}</div>
          <button class="btn btn-secondary btn-sm copy-url-btn" data-url="${escapeHtml(nic.url)}">复制地址</button>
        </div>
      `).join('');
      document.querySelectorAll('.copy-url-btn').forEach(b => {
        b.addEventListener('click', () => copyText(b.dataset.url));
      });
    } catch (err) {
      $('#nic-list').innerHTML = `<div class="empty-hint">${escapeHtml(err.message)}</div>`;
    }
  });
  $('#qr-close').addEventListener('click', () => $('#qr-modal').classList.add('hidden'));

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => showToast('已复制: ' + text)).catch(() => fallbackCopy(text));
    } else {
      fallbackCopy(text);
    }
  }
  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    showToast('已复制: ' + text);
  }

  // --- Resumable Chunked Upload Engine ---
  const dropzone = $('#dropzone');
  $('#btn-pick-files').addEventListener('click', () => $('#file-input').click());
  $('#btn-pick-folder').addEventListener('click', () => $('#folder-input').click());
  $('#file-input').addEventListener('change', (e) => {
    enqueueFiles(Array.from(e.target.files).map(f => ({ file: f, relPath: f.name })));
    e.target.value = '';
  });
  $('#folder-input').addEventListener('change', (e) => {
    enqueueFiles(Array.from(e.target.files).map(f => ({
      file: f,
      relPath: f.webkitRelativePath || f.name
    })));
    e.target.value = '';
  });

  ['dragenter', 'dragover'].forEach(ev => dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropzone.classList.add('dragover');
  }));
  ['dragleave', 'drop'].forEach(ev => dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropzone.classList.remove('dragover');
  }));
  dropzone.addEventListener('drop', async (e) => {
    const items = e.dataTransfer.items;
    const collected = [];
    if (items && items.length > 0 && items[0].webkitGetAsEntry) {
      const walk = (entry, prefix) => new Promise((resolve) => {
        if (entry.isFile) {
          entry.file(f => {
            collected.push({ file: f, relPath: prefix ? `${prefix}/${f.name}` : f.name });
            resolve();
          }, () => resolve());
        } else if (entry.isDirectory) {
          const reader = entry.createReader();
          const readBatch = () => {
            reader.readEntries(async (entries) => {
              if (!entries.length) return resolve();
              for (const child of entries) {
                await walk(child, prefix ? `${prefix}/${entry.name}` : entry.name);
              }
              readBatch();
            }, () => resolve());
          };
          readBatch();
        } else {
          resolve();
        }
      });
      for (const item of items) {
        const entry = item.webkitGetAsEntry();
        if (entry) await walk(entry, '');
      }
    } else {
      for (const f of e.dataTransfer.files) {
        collected.push({ file: f, relPath: f.webkitRelativePath || f.name });
      }
    }
    enqueueFiles(collected);
  });

  $('#btn-clear-done').addEventListener('click', () => {
    state.tasks = state.tasks.filter(t => t.status !== 'done' && t.status !== 'cancelled');
    renderTasks();
  });

  function enqueueFiles(items) {
    if (!items.length) return;
    for (const item of items) {
      const task = {
        id: Math.random().toString(36).slice(2),
        file: item.file,
        relPath: item.relPath,
        size: item.file.size,
        uploadedBytes: 0,
        status: 'queued', // queued | hashing | uploading | paused | done | error | cancelled
        statusText: '等待开始',
        speedBps: 0,
        resumed: false,
        paused: false,
        cancelled: false,
        uploadId: null,
        lastSampleTime: Date.now(),
        lastSampleBytes: 0,
      };
      state.tasks.unshift(task);
      startUploadTask(task);
    }
    renderTasks();
  }

  async function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

  async function startUploadTask(task) {
    task.paused = false;
    task.cancelled = false;
    task.status = 'hashing';
    task.statusText = '计算断点指纹...';
    renderTasks();

    try {
      const fingerprint = await computeFastFingerprint(task.file, task.relPath);
      if (task.cancelled || task.paused) return;

      const initResp = await apiFetch('/api/uploads/init', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          relative_path: task.relPath,
          file_size: task.size,
          mtime_ms: task.file.lastModified || 0,
          fingerprint,
          chunk_size: DEFAULT_CHUNK_SIZE,
          overwrite: false
        })
      });
      const initData = await initResp.json();
      if (!initResp.ok) throw new Error(initData.error || '初始化上传失败');

      task.uploadId = initData.upload_id;
      task.resumed = !!initData.resumed;
      const chunkSize = initData.chunk_size;
      const totalChunks = initData.total_chunks;
      const doneSet = new Set(initData.received_chunks || []);

      const calcUploaded = () => {
        let b = 0;
        for (const idx of doneSet) {
          const start = idx * chunkSize;
          b += Math.min(chunkSize, task.size - start);
        }
        return b;
      };
      task.uploadedBytes = calcUploaded();
      task.lastSampleBytes = task.uploadedBytes;
      task.lastSampleTime = Date.now();
      task.status = 'uploading';
      task.statusText = task.resumed ? `已命中断点，续传中 (${doneSet.size}/${totalChunks})` : '上传中...';
      renderTasks();

      const missing = [];
      for (let i = 0; i < totalChunks; i++) {
        if (!doneSet.has(i)) missing.push(i);
      }

      const concurrency = parseInt($('#concurrency-select').value, 10) || 4;
      let cursor = 0;
      let fatalErr = null;

      async function worker() {
        while (cursor < missing.length && !fatalErr && !task.paused && !task.cancelled) {
          const chunkIdx = missing[cursor++];
          const start = chunkIdx * chunkSize;
          const end = Math.min(start + chunkSize, task.size);
          const buf = new Uint8Array(await task.file.slice(start, end).arrayBuffer());
          const crc = crc32Hex(buf);

          let uploaded = false;
          for (let attempt = 0; attempt < 5; attempt++) {
            if (task.paused || task.cancelled) return;
            try {
              const r = await apiFetch(`/api/uploads/${task.uploadId}/chunks/${chunkIdx}`, {
                method: 'PUT',
                headers: {
                  'Content-Type': 'application/octet-stream',
                  'X-Chunk-CRC32': crc
                },
                body: buf
              });
              if (r.ok) {
                doneSet.add(chunkIdx);
                task.uploadedBytes = calcUploaded();
                const now = Date.now();
                const dt = (now - task.lastSampleTime) / 1000;
                if (dt >= 0.4) {
                  task.speedBps = (task.uploadedBytes - task.lastSampleBytes) / dt;
                  task.lastSampleTime = now;
                  task.lastSampleBytes = task.uploadedBytes;
                }
                task.statusText = `上传中 (${doneSet.size}/${totalChunks} 分片)${task.resumed ? ' · 续传' : ''}`;
                renderTasks();
                uploaded = true;
                break;
              }
              const errJson = await r.json().catch(() => ({}));
              if (r.status === 400 || r.status === 404) {
                throw new Error(errJson.error || `HTTP ${r.status}`);
              }
            } catch (e) {
              if (attempt === 4) {
                fatalErr = e;
              } else {
                task.statusText = `网络抖动，第 ${attempt + 1} 次自动重试分片 #${chunkIdx}...`;
                renderTasks();
                await sleep(Math.min(500 * Math.pow(2, attempt), 6000));
              }
            }
          }
          if (!uploaded && !fatalErr && !task.paused && !task.cancelled) {
            fatalErr = new Error(`分片 #${chunkIdx} 上传失败`);
          }
        }
      }

      const workers = [];
      for (let i = 0; i < Math.min(concurrency, Math.max(1, missing.length)); i++) {
        workers.push(worker());
      }
      await Promise.all(workers);

      if (task.cancelled) {
        if (task.uploadId) {
          await apiFetch(`/api/uploads/${task.uploadId}`, { method: 'DELETE' }).catch(() => {});
        }
        task.status = 'cancelled';
        task.statusText = '已取消并清理';
        renderTasks();
        loadPending();
        return;
      }

      if (task.paused) {
        task.status = 'paused';
        task.speedBps = 0;
        task.statusText = `已暂停 (${doneSet.size}/${totalChunks} 分片已保存，随时可续传)`;
        renderTasks();
        loadPending();
        return;
      }

      if (fatalErr) throw fatalErr;

      task.statusText = '正在校验并保存文件...';
      renderTasks();
      const compResp = await apiFetch(`/api/uploads/${task.uploadId}/complete`, { method: 'POST' });
      const compData = await compResp.json();
      if (!compResp.ok) throw new Error(compData.error || '合并文件失败');

      task.status = 'done';
      task.uploadedBytes = task.size;
      task.speedBps = 0;
      task.statusText = `完成 → 已保存为 ${compData.saved_path}`;
      renderTasks();
      loadFiles('inbox', state.inboxPath);
      loadPending();
    } catch (err) {
      task.status = 'error';
      task.speedBps = 0;
      task.statusText = `中断: ${err.message}（点击“继续”可从断点续传）`;
      renderTasks();
      loadPending();
    }
  }

  function renderTasks() {
    const container = $('#upload-queue');
    if (!state.tasks.length) {
      container.innerHTML = '<div class="empty-hint">暂无上传任务，选择文件后自动开始传输。</div>';
      return;
    }
    container.innerHTML = state.tasks.map(t => {
      const pct = t.size === 0 ? (t.status === 'done' ? 100 : 0) : Math.min(100, Math.round((t.uploadedBytes / t.size) * 100));
      const speedStr = t.speedBps > 0 ? ` · ${formatBytes(t.speedBps)}/s` : '';
      const barClass = t.status === 'done' ? 'done' : (t.status === 'error' ? 'error' : '');
      let actions = '';
      if (t.status === 'uploading' || t.status === 'hashing') {
        actions = `<button class="btn btn-secondary btn-sm act-pause" data-id="${t.id}">暂停</button>
                   <button class="btn btn-danger btn-sm act-cancel" data-id="${t.id}">取消</button>`;
      } else if (t.status === 'paused' || t.status === 'error') {
        actions = `<button class="btn btn-primary btn-sm act-resume" data-id="${t.id}">断点续传</button>
                   <button class="btn btn-danger btn-sm act-cancel" data-id="${t.id}">取消</button>`;
      }
      return `
        <div class="card">
          <div class="task-header">
            <div>
              <div class="task-name">${escapeHtml(t.relPath)}</div>
              <div class="task-meta">${formatBytes(t.uploadedBytes)} / ${formatBytes(t.size)} (${pct}%)${speedStr}</div>
            </div>
            <div class="task-actions">${actions}</div>
          </div>
          <div class="progress-track"><div class="progress-fill ${barClass}" style="width:${pct}%"></div></div>
          <div class="task-meta">${escapeHtml(t.statusText)}</div>
        </div>
      `;
    }).join('');

    container.querySelectorAll('.act-pause').forEach(b => b.addEventListener('click', () => {
      const t = state.tasks.find(x => x.id === b.dataset.id);
      if (t) t.paused = true;
    }));
    container.querySelectorAll('.act-resume').forEach(b => b.addEventListener('click', () => {
      const t = state.tasks.find(x => x.id === b.dataset.id);
      if (t) startUploadTask(t);
    }));
    container.querySelectorAll('.act-cancel').forEach(b => b.addEventListener('click', async () => {
      const t = state.tasks.find(x => x.id === b.dataset.id);
      if (!t) return;
      t.cancelled = true;
      if ((t.status === 'paused' || t.status === 'error') && t.uploadId) {
        await apiFetch(`/api/uploads/${t.uploadId}`, { method: 'DELETE' }).catch(() => {});
        t.status = 'cancelled';
        t.statusText = '已取消并清理';
        renderTasks();
        loadPending();
      }
    }));
  }

  // --- Shared & Inbox Browser ---
  $('#btn-refresh-shares').addEventListener('click', () => loadFiles('shares', state.sharesPath));
  $('#btn-refresh-inbox').addEventListener('click', () => loadFiles('inbox', state.inboxPath));
  $('#btn-refresh-pending').addEventListener('click', () => loadPending());

  async function loadFiles(scope, path) {
    if (scope === 'shares') state.sharesPath = path;
    else state.inboxPath = path;

    renderBreadcrumb(scope, path);
    const listEl = $(`#${scope}-list`);
    listEl.innerHTML = '<div class="empty-hint">加载中...</div>';
    try {
      const resp = await apiFetch(`/api/files?scope=${encodeURIComponent(scope)}&path=${encodeURIComponent(path)}`);
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || '读取目录失败');
      const entries = data.entries || [];
      if (!entries.length) {
        listEl.innerHTML = `<div class="empty-hint">${scope === 'shares' ? '当前暂无共享文件（启动服务端时使用 --share 指定要分享的文件或文件夹）' : '收件箱为空'}</div>`;
        return;
      }
      listEl.innerHTML = entries.map(e => {
        if (e.is_dir) {
          return `
            <div class="file-row">
              <div class="file-left">
                <span class="file-icon">📁</span>
                <div>
                  <a class="file-name file-link open-dir" data-scope="${scope}" data-path="${escapeHtml(e.rel_path)}">${escapeHtml(e.name)}</a>
                  <div class="file-meta">文件夹</div>
                </div>
              </div>
              <button class="btn btn-secondary btn-sm open-dir" data-scope="${scope}" data-path="${escapeHtml(e.rel_path)}">打开</button>
            </div>
          `;
        }
        const dlUrl = `/api/files/download?scope=${encodeURIComponent(scope)}&path=${encodeURIComponent(e.rel_path)}${state.token ? `&token=${encodeURIComponent(state.token)}` : ''}`;
        return `
          <div class="file-row">
            <div class="file-left">
              <span class="file-icon">📄</span>
              <div>
                <div class="file-name">${escapeHtml(e.name)}</div>
                <div class="file-meta">${formatBytes(e.size)} · 支持断点下载</div>
              </div>
            </div>
            <a class="btn btn-primary btn-sm" href="${dlUrl}" download="${escapeHtml(e.name)}">下载</a>
          </div>
        `;
      }).join('');

      listEl.querySelectorAll('.open-dir').forEach(el => {
        el.addEventListener('click', () => loadFiles(el.dataset.scope, el.dataset.path));
      });
    } catch (err) {
      listEl.innerHTML = `<div class="empty-hint">${escapeHtml(err.message)}</div>`;
    }
  }

  function renderBreadcrumb(scope, path) {
    const el = $(`#${scope}-breadcrumb`);
    const parts = path ? path.split('/').filter(Boolean) : [];
    let html = `<button class="crumb" data-path="">${scope === 'shares' ? '共享根目录' : '收件箱根目录'}</button>`;
    let acc = '';
    for (const p of parts) {
      acc = acc ? `${acc}/${p}` : p;
      html += `<span class="crumb-sep">/</span><button class="crumb" data-path="${escapeHtml(acc)}">${escapeHtml(p)}</button>`;
    }
    el.innerHTML = html;
    el.querySelectorAll('.crumb').forEach(b => {
      b.addEventListener('click', () => loadFiles(scope, b.dataset.path));
    });
  }

  // --- Pending Resumable Sessions ---
  async function loadPending() {
    const listEl = $('#pending-list');
    try {
      const resp = await apiFetch('/api/uploads');
      const data = await resp.json();
      const uploads = data.uploads || [];
      const badge = $('#pending-badge');
      if (uploads.length > 0) {
        badge.textContent = String(uploads.length);
        badge.classList.remove('hidden');
      } else {
        badge.classList.add('hidden');
      }
      if (!uploads.length) {
        listEl.innerHTML = '<div class="empty-hint">当前没有未完成的断点续传残留任务。</div>';
        return;
      }
      listEl.innerHTML = uploads.map(u => {
        const pct = u.file_size === 0 ? 0 : Math.min(100, Math.round((u.received_bytes / u.file_size) * 100));
        return `
          <div class="card">
            <div class="task-header">
              <div>
                <div class="task-name">${escapeHtml(u.relative_path)}</div>
                <div class="task-meta">已接收 ${formatBytes(u.received_bytes)} / ${formatBytes(u.file_size)} (${pct}%) · ${u.received_chunks.length}/${u.total_chunks} 分片</div>
              </div>
              <button class="btn btn-danger btn-sm del-pending" data-id="${escapeHtml(u.upload_id)}">删除残留</button>
            </div>
            <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
          </div>
        `;
      }).join('');
      listEl.querySelectorAll('.del-pending').forEach(b => {
        b.addEventListener('click', async () => {
          const r = await apiFetch(`/api/uploads/${b.dataset.id}`, { method: 'DELETE' });
          if (r.ok) {
            showToast('已清理断点临时文件');
            loadPending();
          }
        });
      });
    } catch (err) {
      listEl.innerHTML = `<div class="empty-hint">${escapeHtml(err.message)}</div>`;
    }
  }

  initAuth().catch(err => {
    $('#host-meta').textContent = '连接失败: ' + err.message;
  });
})();
