/* 2FA Toolkit v2.0.0: user interface. */
(function () {
  'use strict';

  var OTP = window.OTP;
  var $ = function (id) { return document.getElementById(id); };
  var QR_LIBRARY = 'vendor/qrcode-4.0.0.js';
  var DEMO_SECRET = 'JBSWY3DPEHPK3PXP';

  /* ------------------------------------------------------------------ */
  /* Helpers                                                             */
  /* ------------------------------------------------------------------ */

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      if (k === 'text') node.textContent = attrs[k];
      else if (k === 'className') node.className = attrs[k];
      else node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) { node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return node;
  }

  function hex(bytes) {
    return Array.prototype.map.call(bytes, function (b) { return b.toString(16).padStart(2, '0'); }).join('');
  }

  function groupCode(code) {
    var split = code.length === 8 ? 4 : 3;
    return [code.slice(0, split), code.slice(split)];
  }

  function groupSecret(s) {
    return s.replace(/(.{4})/g, '$1 ').trim();
  }

  var toastTimer;
  function toast(message) {
    var t = $('toast');
    t.textContent = message;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove('show'); }, 1600);
  }

  function copyText(text, message) {
    var done = function () { toast(message || 'Copied'); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { legacyCopy(text) && done(); });
    } else if (legacyCopy(text)) {
      done();
    }
  }

  function legacyCopy(text) {
    var ta = el('textarea', { readonly: '', 'aria-hidden': 'true' });
    ta.value = text;
    ta.className = 'offscreen';
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove();
    if (!ok) toast('Copy failed. Select the text and copy it manually.');
    return ok;
  }

  function setStatus(node, kind, message) {
    node.className = 'status' + (kind ? ' ' + kind : '');
    node.textContent = message || '';
  }

  function setRadio(group, attr, value) {
    group.querySelectorAll('[role="radio"]').forEach(function (b) {
      b.setAttribute('aria-checked', String(b.getAttribute(attr) === value));
    });
  }

  var qrPromise = null;
  function loadQr() {
    if (window.QRCode) return Promise.resolve(window.QRCode);
    if (!qrPromise) {
      qrPromise = new Promise(function (resolve, reject) {
        var s = el('script', { src: QR_LIBRARY });
        s.onload = function () { resolve(window.QRCode); };
        s.onerror = function () { qrPromise = null; reject(new Error('Could not load the QR library.')); };
        document.head.appendChild(s);
      });
    }
    return qrPromise;
  }

  if (!window.crypto || !window.crypto.subtle) {
    document.querySelector('main').prepend(el('div', { className: 'card status err', text:
      'This browser blocks Web Crypto on this page, so codes cannot be generated. Open the page over https:// or as a local file.' }));
  }

  /* ------------------------------------------------------------------ */
  /* Navigation and theme                                                */
  /* ------------------------------------------------------------------ */

  var VIEWS = ['code', 'scan', 'create', 'test'];
  var currentView = null;

  function showView(name) {
    if (VIEWS.indexOf(name) === -1) name = 'code';
    if (name === currentView) return;
    var previous = currentView;
    currentView = name;
    VIEWS.forEach(function (v) {
      $('view-' + v).hidden = v !== name;
      var tab = $('tab-' + v);
      tab.setAttribute('aria-selected', String(v === name));
      tab.tabIndex = v === name ? 0 : -1;
    });
    if (previous === 'scan') stopCamera();
    if (name === 'test') runSelfTest();
    if (name === 'create') enterCreate();
    if (location.hash.slice(1) !== name) history.replaceState(null, '', '#' + name);
  }

  document.querySelectorAll('.tabs button').forEach(function (b, i, all) {
    b.addEventListener('click', function () { showView(b.dataset.view); });
    b.addEventListener('keydown', function (e) {
      var d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
      if (!d) return;
      var next = all[(i + d + all.length) % all.length];
      next.focus();
      showView(next.dataset.view);
    });
  });
  window.addEventListener('hashchange', function () { showView(location.hash.slice(1)); });
  document.addEventListener('click', function (e) {
    var a = e.target.closest('a[href^="#"]');
    if (a && VIEWS.indexOf(a.getAttribute('href').slice(1)) !== -1) {
      e.preventDefault();
      showView(a.getAttribute('href').slice(1));
    }
  });

  $('theme-toggle').addEventListener('click', function () {
    var root = document.documentElement;
    var current = root.getAttribute('data-theme') ||
      (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    var next = current === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    try { localStorage.setItem('2fa-toolkit-theme', next); } catch (e) { /* ignore */ }
  });

  if (/Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)) $('paste-key').textContent = '⌘';

  /* ------------------------------------------------------------------ */
  /* Code view                                                           */
  /* ------------------------------------------------------------------ */

  var state = { type: 'totp', digits: 6, algorithm: 'SHA1', period: 30, counter: 0, key: null, label: null };
  var lastRenderKey = null;
  var renderToken = 0;

  var secretInput = $('secret');
  var typeGroup = document.querySelector('#code-settings .segmented');

  function applySettingsToForm() {
    setRadio(typeGroup, 'data-type', state.type);
    $('digits').value = String(state.digits);
    $('algorithm').value = state.algorithm;
    $('period').value = String(state.period);
    $('counter').value = String(state.counter);
    $('period-setting').hidden = state.type !== 'totp';
    $('counter-setting').hidden = state.type !== 'hotp';
    $('ring').classList.toggle('hotp', state.type === 'hotp');
  }

  function setLabel(issuer, account) {
    var chip = $('account-chip');
    var text = [issuer, account].filter(Boolean).join(' · ');
    state.label = text || null;
    chip.textContent = text;
    chip.hidden = !text;
  }

  /** Load an account (from a link, a scan or the Create view) into the Code view. */
  function loadAccount(a) {
    state.type = a.type;
    state.digits = a.digits;
    state.algorithm = a.algorithm;
    state.period = a.period;
    state.counter = a.counter || 0;
    secretInput.value = groupSecret(a.secret);
    applySettingsToForm();
    onSecretChange();
    setLabel(a.issuer, a.account);
  }

  function onSecretChange() {
    var value = secretInput.value.trim();
    var status = $('secret-status');

    if (/^otpauth(-migration)?:/i.test(value)) {
      var parsed = OTP.parseOtpauth(value);
      if (parsed.ok) {
        loadAccount(parsed.account);
        setStatus(status, 'ok', 'Imported from link. ' + statusDetails(OTP.parseSecret(parsed.account.secret)));
        return;
      }
      state.key = null;
      setStatus(status, 'err', parsed.error);
      setLabel(null, null);
      render();
      return;
    }

    var result = OTP.parseSecret(value);
    if (result.empty) {
      state.key = null;
      setStatus(status, '', '');
      setLabel(null, null);
    } else if (!result.ok) {
      state.key = null;
      setStatus(status, 'err', result.error);
    } else {
      state.key = result.bytes;
      setStatus(status, result.warning ? 'warn' : 'ok', result.warning || statusDetails(result));
    }
    render();
  }

  function statusDetails(result) {
    var notes = [result.bits + '-bit key'];
    if (/[\s\-_=]/.test(secretInput.value) || /[a-z]/.test(secretInput.value)) notes.push('spaces, dashes and case ignored');
    return 'Valid ' + notes.join(', ') + '.';
  }

  secretInput.addEventListener('input', function () {
    if (!/^otpauth/i.test(secretInput.value.trim())) setLabel(null, null);
    onSecretChange();
  });

  $('secret-clear').addEventListener('click', function () {
    secretInput.value = '';
    // Clearing starts fresh, so settings from an imported link don't leak into the next key.
    state.type = 'totp'; state.digits = 6; state.algorithm = 'SHA1'; state.period = 30; state.counter = 0;
    applySettingsToForm();
    setLabel(null, null);
    onSecretChange();
    secretInput.focus();
  });

  $('secret-mask').addEventListener('click', function () {
    var hide = secretInput.type === 'text';
    secretInput.type = hide ? 'password' : 'text';
    this.setAttribute('aria-pressed', String(hide));
    this.setAttribute('aria-label', hide ? 'Show secret' : 'Hide secret');
    this.title = hide ? 'Show secret' : 'Hide secret';
    this.querySelector('.i-eye').style.display = hide ? 'none' : '';
    this.querySelector('.i-eye-off').style.display = hide ? 'block' : 'none';
  });
  $('secret-mask').querySelector('.i-eye-off').style.display = 'none';

  $('try-demo').addEventListener('click', function () {
    secretInput.value = groupSecret(DEMO_SECRET);
    onSecretChange();
    setLabel('Demo', 'example key');
  });

  typeGroup.addEventListener('click', function (e) {
    var b = e.target.closest('[data-type]');
    if (!b) return;
    state.type = b.dataset.type;
    applySettingsToForm();
    render();
  });
  $('digits').addEventListener('change', function () { state.digits = +this.value; render(); });
  $('algorithm').addEventListener('change', function () { state.algorithm = this.value; render(); });
  $('period').addEventListener('input', function () {
    var p = parseInt(this.value, 10);
    if (p >= 1 && p <= 3600) { state.period = p; render(); }
  });
  function setCounter(c) {
    state.counter = Math.max(0, Math.min(Number.MAX_SAFE_INTEGER, c || 0));
    $('counter').value = String(state.counter);
    render();
  }
  $('counter').addEventListener('input', function () {
    var c = parseInt(this.value, 10);
    if (c >= 0) { state.counter = c; render(); }
  });
  $('counter-inc').addEventListener('click', function () { setCounter(state.counter + 1); });
  $('counter-dec').addEventListener('click', function () { setCounter(state.counter - 1); });

  function currentCode() { return $('code').dataset.value || ''; }
  $('copy-code').addEventListener('click', function () { if (currentCode()) copyText(currentCode(), 'Code copied'); });
  $('code').addEventListener('click', function () { if (currentCode()) copyText(currentCode(), 'Code copied'); });

  function setCodeText(node, code) {
    node.textContent = '';
    var parts = groupCode(code);
    node.appendChild(document.createTextNode(parts[0]));
    node.appendChild(el('span', { className: 'gap', 'aria-hidden': 'true' }));
    node.appendChild(document.createTextNode(parts[1]));
    node.dataset.value = code;
    node.setAttribute('aria-label', code.split('').join(' '));
  }

  /** Called on every settings change and by the clock tick. Regenerates when the step changes. */
  function render() {
    var has = !!state.key;
    $('output-empty').hidden = has;
    $('output').hidden = !has;
    $('explain').hidden = !has;
    if (!has) { lastRenderKey = null; return; }

    var now = Date.now();
    var counter = state.type === 'totp' ? OTP.timeStep(now, state.period) : state.counter;
    var renderKey = [hex(state.key), state.type, state.digits, state.algorithm, state.period, counter].join('|');
    updateRing(now);
    if (renderKey === lastRenderKey) return;
    lastRenderKey = renderKey;

    var token = ++renderToken;
    var opts = { digits: state.digits, algorithm: state.algorithm };
    Promise.all([OTP.hotp(state.key, counter, opts), OTP.hotp(state.key, counter + 1, opts)]).then(function (r) {
      if (token !== renderToken) return;
      setCodeText($('code'), r[0].code);
      var sub = $('code-sub');
      sub.textContent = '';
      sub.appendChild(document.createTextNode(state.type === 'totp' ? 'Next code ' : 'Counter ' + counter + ' · next '));
      sub.appendChild(el('span', { className: 'mono', text: groupCode(r[1].code).join(' ') }));
      if (state.type === 'hotp') {
        sub.appendChild(document.createTextNode(' · '));
        var adv = el('button', { type: 'button', className: 'link-btn', text: 'Use next' });
        adv.addEventListener('click', function () { setCounter(state.counter + 1); });
        sub.appendChild(adv);
      }
      renderExplain(counter, r[0]);
    }, function (e) {
      if (token !== renderToken) return;
      setStatus($('secret-status'), 'err', 'Could not generate a code: ' + e.message);
    });
  }

  var RING = 119.38;
  function updateRing(now) {
    var ring = $('ring'), code = $('code');
    if (state.type !== 'totp') {
      $('ring-text').textContent = '#' + (state.counter > 999 ? '…' : state.counter);
      ring.classList.remove('expiring');
      code.classList.remove('expiring');
      return;
    }
    var periodMs = state.period * 1000;
    var remainingMs = periodMs - (now % periodMs);
    var secs = Math.ceil(remainingMs / 1000);
    $('ring-text').textContent = secs;
    $('ring-bar').style.strokeDashoffset = String(RING * (1 - remainingMs / periodMs));
    var expiring = secs <= 5;
    ring.classList.toggle('expiring', expiring);
    code.classList.toggle('expiring', expiring);
  }

  function renderExplain(counter, r) {
    var list = $('explain-list');
    list.textContent = '';
    var add = function (label, value) { list.appendChild(el('dt', { text: label })); list.appendChild(el('dd', null, [value])); };
    var keyHex = hex(state.key);
    add('Key (hex)', keyHex + ' (' + state.key.length * 8 + ' bits)');
    if (state.type === 'totp') add('Time step', 'floor(' + Math.floor(Date.now() / 1000) + ' / ' + state.period + ') = ' + counter);
    add('Counter (8 bytes)', BigInt(counter).toString(16).padStart(16, '0'));
    var h = hex(r.hmac);
    var dd = el('span');
    dd.appendChild(document.createTextNode(h.slice(0, r.offset * 2)));
    dd.appendChild(el('span', { className: 'hl', text: h.slice(r.offset * 2, r.offset * 2 + 8) }));
    dd.appendChild(document.createTextNode(h.slice(r.offset * 2 + 8)));
    add('HMAC-' + state.algorithm.replace('SHA', 'SHA-'), dd);
    var bin = parseInt(h.slice(r.offset * 2, r.offset * 2 + 8), 16) & 0x7fffffff;
    add('Offset', 'last nibble = ' + r.offset);
    add('Truncated', '0x' + bin.toString(16) + ' = ' + bin);
    add('Code', bin + ' mod 10^' + state.digits + ' = ' + r.code);
  }

  setInterval(function () { if (currentView === 'code') render(); }, 250);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) render(); });

  /* ------------------------------------------------------------------ */
  /* Scan view                                                           */
  /* ------------------------------------------------------------------ */

  var scanCanvas = $('scan-canvas');
  var scanCtx = scanCanvas.getContext('2d', { willReadFrequently: true });
  var lastScanText = '';
  var lastScanAccount = null;

  function scanStatus(kind, msg) { setStatus($('scan-status'), kind, msg); }

  function resetScan() {
    stopCamera();
    $('scan-preview').hidden = true;
    $('drop-inner').hidden = false;
    $('scan-result').hidden = true;
    $('scan-file').value = '';
    scanStatus('', '');
  }
  $('scan-reset').addEventListener('click', resetScan);

  function decodeWithLibrary(QR, imageData) {
    try {
      return new QR.Decoder().setOptions({ canOverwriteImage: false })
        .decode(imageData.data, imageData.width, imageData.height);
    } catch (e) { return null; }
  }

  function detectWithBrowser(source) {
    if (!('BarcodeDetector' in window)) return Promise.resolve(null);
    try {
      return new window.BarcodeDetector({ formats: ['qr_code'] }).detect(source)
        .then(function (codes) { return codes.length ? { data: codes[0].rawValue, corners: codes[0].cornerPoints } : null; })
        .catch(function () { return null; });
    } catch (e) { return Promise.resolve(null); }
  }

  function drawOutline(points) {
    if (!points || points.length < 4) return;
    var w = Math.max(3, scanCanvas.width / 160);
    scanCtx.lineWidth = w;
    scanCtx.strokeStyle = '#22c55e';
    scanCtx.lineJoin = 'round';
    scanCtx.beginPath();
    scanCtx.moveTo(points[0].x, points[0].y);
    for (var i = 1; i < points.length; i++) scanCtx.lineTo(points[i].x, points[i].y);
    scanCtx.closePath();
    scanCtx.stroke();
  }

  function libraryCorners(loc) {
    return loc ? [loc.topLeft, loc.topRight, loc.bottomRight, loc.bottomLeft] : null;
  }

  function scanImageFile(file) {
    if (!file || !/^image\//.test(file.type)) { scanStatus('err', 'That file is not an image.'); return; }
    stopCamera();
    scanStatus('', 'Reading image…');
    var url = URL.createObjectURL(file);
    var img = new Image();
    img.onload = function () {
      URL.revokeObjectURL(url);
      scanImage(img, img.naturalWidth, img.naturalHeight);
    };
    img.onerror = function () { URL.revokeObjectURL(url); scanStatus('err', 'Could not open that image.'); };
    img.src = url;
  }

  function scanImage(source, width, height) {
    var scale = Math.min(1, 1200 / Math.max(width, height));
    // Upscale tiny images so small QR codes have enough pixels per module.
    if (Math.max(width, height) < 300) scale = 300 / Math.max(width, height);
    scanCanvas.width = Math.round(width * scale);
    scanCanvas.height = Math.round(height * scale);
    scanCtx.imageSmoothingEnabled = scale < 1;
    scanCtx.fillStyle = '#fff';
    scanCtx.fillRect(0, 0, scanCanvas.width, scanCanvas.height);
    scanCtx.drawImage(source, 0, 0, scanCanvas.width, scanCanvas.height);
    $('drop-inner').hidden = true;
    $('scan-preview').hidden = false;
    scanCanvas.hidden = false;
    $('scan-video').hidden = true;

    var imageData = scanCtx.getImageData(0, 0, scanCanvas.width, scanCanvas.height);
    loadQr().then(function (QR) {
      var r = decodeWithLibrary(QR, imageData);
      if (r) return { data: r.data, corners: libraryCorners(r.location) };
      return detectWithBrowser(scanCanvas);
    }).then(function (r) {
      if (!r) {
        $('scan-result').hidden = true;
        scanStatus('err', 'No QR code found. Try a sharper or tighter crop of the code.');
        return;
      }
      drawOutline(r.corners);
      showScanResult(r.data);
    }, function (e) { scanStatus('err', e.message); });
  }

  function showScanResult(text) {
    lastScanText = text;
    lastScanAccount = null;
    var fields = $('scan-fields');
    fields.textContent = '';
    $('scan-result').hidden = false;
    $('scan-raw').textContent = text;

    if (/^otpauth(-migration)?:/i.test(text)) {
      var parsed = OTP.parseOtpauth(text);
      if (parsed.ok) {
        var a = lastScanAccount = parsed.account;
        $('scan-result-title').textContent = '2FA account found';
        var add = function (k, v, mono) { fields.appendChild(el('dt', { text: k })); fields.appendChild(el('dd', { text: v, className: mono ? 'mono' : '' })); };
        if (a.issuer) add('Issuer', a.issuer);
        if (a.account) add('Account', a.account);
        add('Secret', groupSecret(a.secret), true);
        add('Type', a.type === 'totp' ? 'Time-based (TOTP), every ' + a.period + ' seconds' : 'Counter-based (HOTP), counter ' + a.counter);
        add('Format', a.digits + ' digits, ' + a.algorithm.replace('SHA', 'SHA-'));
        scanStatus('ok', 'QR code read.');
      } else {
        $('scan-result-title').textContent = 'Link could not be used';
        scanStatus('err', parsed.error);
      }
    } else {
      $('scan-result-title').textContent = 'QR code contents';
      scanStatus('ok', 'QR code read. It does not contain a 2FA account.');
    }
    $('scan-use').hidden = !lastScanAccount;
  }

  $('scan-use').addEventListener('click', function () {
    if (!lastScanAccount) return;
    loadAccount(lastScanAccount);
    showView('code');
  });
  $('scan-copy').addEventListener('click', function () { copyText(lastScanText); });
  $('scan-file').addEventListener('change', function () { scanImageFile(this.files[0]); });

  var dz = $('dropzone');
  ['dragenter', 'dragover'].forEach(function (t) {
    dz.addEventListener(t, function (e) { e.preventDefault(); dz.classList.add('drag'); });
  });
  ['dragleave', 'drop'].forEach(function (t) {
    dz.addEventListener(t, function (e) { e.preventDefault(); dz.classList.remove('drag'); });
  });
  dz.addEventListener('drop', function (e) {
    var f = e.dataTransfer && e.dataTransfer.files[0];
    if (f) scanImageFile(f);
  });
  // Stop the browser from opening a dropped file if it misses the drop zone.
  window.addEventListener('dragover', function (e) { e.preventDefault(); });
  window.addEventListener('drop', function (e) {
    e.preventDefault();
    if (currentView === 'scan' && e.dataTransfer && e.dataTransfer.files[0]) scanImageFile(e.dataTransfer.files[0]);
  });

  document.addEventListener('paste', function (e) {
    var data = e.clipboardData;
    if (!data) return;
    if (currentView === 'scan') {
      var item = Array.prototype.find.call(data.items || [], function (i) { return i.kind === 'file' && /^image\//.test(i.type); });
      if (item) { e.preventDefault(); scanImageFile(item.getAsFile()); return; }
      var text = data.getData('text');
      if (text && /^otpauth/i.test(text.trim())) { e.preventDefault(); showScanResult(text.trim()); }
      return;
    }
    if (currentView === 'code' && document.activeElement !== secretInput && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) {
      var t = data.getData('text');
      if (t) { e.preventDefault(); secretInput.value = t.trim(); secretInput.dispatchEvent(new Event('input')); }
    }
  });

  // Camera
  var stream = null, camTimer = null, camBusy = false;
  var frameCanvas = document.createElement('canvas');
  var frameCtx = frameCanvas.getContext('2d', { willReadFrequently: true });

  function stopCamera() {
    clearTimeout(camTimer);
    camTimer = null;
    if (stream) stream.getTracks().forEach(function (t) { t.stop(); });
    stream = null;
    var v = $('scan-video');
    v.srcObject = null;
    v.hidden = true;
  }

  $('scan-camera').addEventListener('click', function () {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      scanStatus('err', 'Camera access is not available here. It needs https:// and a browser with camera support.');
      return;
    }
    scanStatus('', 'Starting camera…');
    Promise.all([
      loadQr().catch(function () { return null; }),
      navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment', width: { ideal: 1280 } }, audio: false })
    ]).then(function (r) {
      var QR = r[0];
      stream = r[1];
      var v = $('scan-video');
      v.srcObject = stream;
      v.hidden = false;
      scanCanvas.hidden = true;
      $('drop-inner').hidden = true;
      $('scan-preview').hidden = false;
      $('scan-result').hidden = true;
      return v.play().then(function () {
        scanStatus('', 'Point the camera at a QR code.');
        scanLoop(QR);
      });
    }).catch(function (e) {
      stopCamera();
      scanStatus('err', e && e.name === 'NotAllowedError'
        ? 'Camera permission was denied. Allow it in your browser settings, or choose an image instead.'
        : 'Could not start the camera' + (e && e.message ? ': ' + e.message : '.'));
    });
  });

  function scanLoop(QR) {
    if (!stream) return;
    var v = $('scan-video');
    var next = function () { camBusy = false; camTimer = setTimeout(function () { scanLoop(QR); }, 180); };
    if (camBusy || !v.videoWidth) { next(); return; }
    camBusy = true;
    detectWithBrowser(v).then(function (r) {
      if (!r && QR) {
        var scale = Math.min(1, 800 / Math.max(v.videoWidth, v.videoHeight));
        frameCanvas.width = Math.round(v.videoWidth * scale);
        frameCanvas.height = Math.round(v.videoHeight * scale);
        frameCtx.drawImage(v, 0, 0, frameCanvas.width, frameCanvas.height);
        var lib = decodeWithLibrary(QR, frameCtx.getImageData(0, 0, frameCanvas.width, frameCanvas.height));
        if (lib) r = { data: lib.data, corners: (libraryCorners(lib.location) || []).map(function (p) { return { x: p.x / scale, y: p.y / scale }; }) };
      }
      if (!r || !stream) { next(); return; }
      scanCanvas.width = v.videoWidth;
      scanCanvas.height = v.videoHeight;
      scanCtx.drawImage(v, 0, 0);
      stopCamera();
      scanCanvas.hidden = false;
      drawOutline(r.corners);
      showScanResult(r.data);
    });
  }

  /* ------------------------------------------------------------------ */
  /* Create view                                                         */
  /* ------------------------------------------------------------------ */

  var createMode = 'account';
  var createAccount = null;
  var qrMatrix = null;
  var createGroup = document.querySelector('#view-create .segmented');

  function enterCreate() {
    if (createMode === 'account' && !$('c-secret').value.trim()) $('c-secret').value = groupSecret(OTP.randomSecret(20));
    updateCreate();
  }

  createGroup.addEventListener('click', function (e) {
    var b = e.target.closest('[data-mode]');
    if (!b) return;
    createMode = b.dataset.mode;
    setRadio(createGroup, 'data-mode', createMode);
    $('create-account').hidden = createMode !== 'account';
    $('create-text').hidden = createMode !== 'text';
    $('c-uri-label').textContent = createMode === 'account' ? 'otpauth link' : 'Text';
    $('c-copy').textContent = createMode === 'account' ? 'Copy link' : 'Copy text';
    $('c-open').hidden = createMode !== 'account';
    enterCreate();
  });

  $('c-generate').addEventListener('click', function () {
    $('c-secret').value = groupSecret(OTP.randomSecret(20));
    updateCreate();
  });

  ['c-issuer', 'c-account', 'c-secret', 'c-period', 'c-counter', 'c-text'].forEach(function (id) {
    $(id).addEventListener('input', updateCreate);
  });
  ['c-type', 'c-digits', 'c-algorithm', 'c-ec'].forEach(function (id) {
    $(id).addEventListener('change', updateCreate);
  });

  function updateCreate() {
    var type = $('c-type').value;
    $('c-period-setting').hidden = type !== 'totp';
    $('c-counter-setting').hidden = type !== 'hotp';
    createAccount = null;
    var content = '';

    if (createMode === 'account') {
      var s = OTP.parseSecret($('c-secret').value);
      var st = $('c-secret-status');
      if (!s.ok) {
        setStatus(st, s.empty ? '' : 'err', s.empty ? 'Enter a secret or press Generate.' : s.error);
        $('c-uri').value = '';
        renderQr(null, s.empty ? 'Your QR code will appear here.' : 'Fix the secret key to see the QR code.');
        return;
      }
      setStatus(st, s.warning ? 'warn' : 'ok', s.warning || 'Valid ' + s.bits + '-bit key.');
      var period = parseInt($('c-period').value, 10);
      var counter = parseInt($('c-counter').value, 10);
      createAccount = {
        type: type,
        issuer: $('c-issuer').value.trim(),
        account: $('c-account').value.trim(),
        secret: s.normalized,
        algorithm: $('c-algorithm').value,
        digits: +$('c-digits').value,
        period: period >= 1 && period <= 3600 ? period : 30,
        counter: counter >= 0 ? counter : 0
      };
      content = OTP.buildOtpauth(createAccount);
    } else {
      content = $('c-text').value;
    }

    $('c-uri').value = content;
    if (!content) { renderQr(null, 'Your QR code will appear here.'); return; }
    renderQr(content);
  }

  function renderQr(content, message) {
    var box = $('qr-box');
    box.textContent = '';
    box.classList.remove('err');
    qrMatrix = null;
    var buttons = ['c-copy', 'c-download', 'c-open'];
    buttons.forEach(function (id) { $(id).disabled = !content; });
    if (!content) { box.appendChild(el('p', { text: message })); return; }

    loadQr().then(function (QR) {
      if ($('c-uri').value !== content) return; // superseded
      var enc = new QR.Encoder();
      enc.setErrorCorrectionLevel(QR.ErrorCorrectionLevel[$('c-ec').value]);
      enc.setEncodingHint(false);
      try {
        enc.write(new QR.QRByte(content)).make();
      } catch (e) {
        box.classList.add('err');
        box.appendChild(el('p', { text: 'Too much text for a QR code. Shorten it or lower the error correction.' }));
        buttons.forEach(function (id) { $(id).disabled = id === 'c-copy' ? false : true; });
        return;
      }
      var size = enc.getMatrixSize();
      qrMatrix = { size: size, dark: function (r, c) { return enc.isDark(r, c); } };
      var quiet = 4, total = size + quiet * 2, d = '';
      for (var r = 0; r < size; r++) {
        for (var c = 0; c < size; c++) {
          if (enc.isDark(r, c)) d += 'M' + (c + quiet) + ' ' + (r + quiet) + 'h1v1h-1z';
        }
      }
      var ns = 'http://www.w3.org/2000/svg';
      var svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('viewBox', '0 0 ' + total + ' ' + total);
      svg.setAttribute('shape-rendering', 'crispEdges');
      svg.setAttribute('role', 'img');
      svg.setAttribute('aria-label', 'QR code');
      var bg = document.createElementNS(ns, 'rect');
      bg.setAttribute('width', total); bg.setAttribute('height', total); bg.setAttribute('fill', '#fff');
      var path = document.createElementNS(ns, 'path');
      path.setAttribute('d', d); path.setAttribute('fill', '#000');
      svg.appendChild(bg); svg.appendChild(path);
      box.textContent = '';
      box.appendChild(svg);
    }, function (e) {
      box.classList.add('err');
      box.appendChild(el('p', { text: e.message }));
    });
  }

  $('c-copy').addEventListener('click', function () {
    if ($('c-uri').value) copyText($('c-uri').value, createMode === 'account' ? 'Link copied' : 'Text copied');
  });

  $('c-download').addEventListener('click', function () {
    if (!qrMatrix) return;
    var scale = 12, quiet = 4, total = (qrMatrix.size + quiet * 2) * scale;
    var c = document.createElement('canvas');
    c.width = c.height = total;
    var ctx = c.getContext('2d');
    ctx.fillStyle = '#fff';
    ctx.fillRect(0, 0, total, total);
    ctx.fillStyle = '#000';
    for (var r = 0; r < qrMatrix.size; r++) {
      for (var col = 0; col < qrMatrix.size; col++) {
        if (qrMatrix.dark(r, col)) ctx.fillRect((col + quiet) * scale, (r + quiet) * scale, scale, scale);
      }
    }
    var name = (createMode === 'account' && createAccount && (createAccount.issuer || createAccount.account)) || 'qr-code';
    name = name.replace(/[^a-z0-9._-]+/gi, '-').replace(/^-+|-+$/g, '').toLowerCase() || 'qr-code';
    c.toBlob(function (blob) {
      var url = URL.createObjectURL(blob);
      var a = el('a', { href: url, download: name + '.png' });
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    }, 'image/png');
  });

  $('c-open').addEventListener('click', function () {
    if (!createAccount) return;
    loadAccount(createAccount);
    showView('code');
  });

  /* ------------------------------------------------------------------ */
  /* Self-test view                                                      */
  /* ------------------------------------------------------------------ */

  var testRan = false;
  function runSelfTest() {
    if (testRan) return;
    testRan = true;
    var summary = $('test-summary');
    OTP.selfTest().then(function (results) {
      var passed = results.filter(function (r) { return r.pass; }).length;
      var all = passed === results.length;
      summary.className = 'test-summary ' + (all ? 'ok' : 'err');
      summary.textContent = (all ? '✓ ' : '✗ ') + passed + ' of ' + results.length + ' test vectors pass in this browser';
      var tbody = document.querySelector('#test-table tbody');
      tbody.textContent = '';
      results.forEach(function (r) {
        var input = r.type === 'HOTP' ? 'counter ' + r.counter : 't = ' + r.time;
        tbody.appendChild(el('tr', null, [
          el('td', { text: r.rfc + ' ' + r.type }),
          el('td', { text: r.algorithm.replace('SHA', 'SHA-') }),
          el('td', { text: input }),
          el('td', { text: r.expected }),
          el('td', { text: r.actual }),
          el('td', { className: r.pass ? 'pass' : 'fail', text: r.pass ? '✓' : '✗' })
        ]));
      });
    }, function (e) {
      summary.className = 'test-summary err';
      summary.textContent = 'Self-test could not run: ' + e.message;
    });
  }

  /* ------------------------------------------------------------------ */
  /* Start                                                               */
  /* ------------------------------------------------------------------ */

  applySettingsToForm();
  showView(location.hash.slice(1) || 'code');
  if (currentView === 'code') secretInput.focus({ preventScroll: true });
})();
