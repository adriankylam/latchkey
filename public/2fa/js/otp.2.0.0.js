/*
 * 2FA Toolkit: OTP core (HOTP RFC 4226, TOTP RFC 6238, base32 RFC 4648, otpauth URIs).
 * Uses the browser's Web Crypto API. No network, no storage.
 */
(function (root) {
  'use strict';

  var ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  var ALGORITHMS = { 'SHA1': 'SHA-1', 'SHA256': 'SHA-256', 'SHA512': 'SHA-512' };
  // Unpadded base32 strings can only have these lengths mod 8 (RFC 4648 section 6).
  var VALID_REMAINDERS = [0, 2, 4, 5, 7];
  var TYPO_HINTS = { '0': '"O"', '1': '"I" or "L"', '8': '"B"' };

  /**
   * Clean and validate a base32 secret.
   * Returns { ok, bytes, normalized, bits, error, warning }.
   */
  function parseSecret(input) {
    var raw = String(input || '');
    var normalized = raw.replace(/[\s\-_]/g, '').replace(/=+$/, '').toUpperCase();

    if (!normalized) return { ok: false, empty: true, error: 'Enter a secret key.' };

    var bad = [];
    for (var i = 0; i < normalized.length; i++) {
      if (ALPHABET.indexOf(normalized[i]) === -1 && bad.indexOf(normalized[i]) === -1) bad.push(normalized[i]);
    }
    if (bad.length) {
      var hints = bad.filter(function (c) { return TYPO_HINTS[c]; })
        .map(function (c) { return '"' + c + '" → ' + TYPO_HINTS[c]; });
      return {
        ok: false,
        normalized: normalized,
        badChars: bad,
        error: 'Not a valid base32 secret: ' + bad.map(function (c) { return '"' + c + '"'; }).join(', ') +
          (bad.length === 1 ? ' is' : ' are') + ' not allowed. Base32 uses only A–Z and 2–7.' +
          (hints.length ? ' Did you mean ' + hints.join(', ') + '?' : '')
      };
    }

    if (VALID_REMAINDERS.indexOf(normalized.length % 8) === -1) {
      return {
        ok: false,
        normalized: normalized,
        error: 'This secret has ' + normalized.length + ' characters, which is not a valid base32 length. ' +
          'A character is probably missing or extra.'
      };
    }

    var bytes = base32Decode(normalized);
    var bits = bytes.length * 8;
    var warning = null;
    if (bits < 80) warning = 'This key is only ' + bits + ' bits. Real 2FA secrets are usually 80–160 bits, so check it is complete.';

    return { ok: true, bytes: bytes, normalized: normalized, bits: bits, warning: warning };
  }

  function base32Decode(clean) {
    var out = new Uint8Array(Math.floor(clean.length * 5 / 8));
    var buffer = 0, bitsLeft = 0, index = 0;
    for (var i = 0; i < clean.length; i++) {
      buffer = (buffer << 5) | ALPHABET.indexOf(clean[i]);
      bitsLeft += 5;
      if (bitsLeft >= 8) {
        bitsLeft -= 8;
        out[index++] = (buffer >>> bitsLeft) & 0xff;
      }
    }
    return out;
  }

  function base32Encode(bytes) {
    var out = '', buffer = 0, bitsLeft = 0;
    for (var i = 0; i < bytes.length; i++) {
      buffer = (buffer << 8) | bytes[i];
      bitsLeft += 8;
      while (bitsLeft >= 5) {
        bitsLeft -= 5;
        out += ALPHABET[(buffer >>> bitsLeft) & 31];
      }
    }
    if (bitsLeft > 0) out += ALPHABET[(buffer << (5 - bitsLeft)) & 31];
    return out;
  }

  function randomSecret(byteLength) {
    var bytes = new Uint8Array(byteLength || 20);
    root.crypto.getRandomValues(bytes);
    return base32Encode(bytes);
  }

  function counterBytes(counter) {
    var buf = new Uint8Array(8);
    var c = BigInt(counter);
    for (var i = 7; i >= 0; i--) {
      buf[i] = Number(c & 0xffn);
      c >>= 8n;
    }
    return buf;
  }

  var keyCache = new Map();
  function importKey(bytes, algorithm) {
    var id = algorithm + ':' + Array.prototype.join.call(bytes, ',');
    if (!keyCache.has(id)) {
      if (keyCache.size > 20) keyCache.clear();
      keyCache.set(id, root.crypto.subtle.importKey(
        'raw', bytes, { name: 'HMAC', hash: ALGORITHMS[algorithm] }, false, ['sign']));
    }
    return keyCache.get(id);
  }

  /** HOTP (RFC 4226). Returns a Promise of { code, hmac (Uint8Array), offset }. */
  function hotp(keyBytes, counter, options) {
    options = options || {};
    var digits = options.digits || 6;
    var algorithm = normalizeAlgorithm(options.algorithm);
    return importKey(keyBytes, algorithm)
      .then(function (key) { return root.crypto.subtle.sign('HMAC', key, counterBytes(counter)); })
      .then(function (sig) {
        var hmac = new Uint8Array(sig);
        var offset = hmac[hmac.length - 1] & 0x0f;
        var binary = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
        var code = String(binary % Math.pow(10, digits)).padStart(digits, '0');
        return { code: code, hmac: hmac, offset: offset };
      });
  }

  /** Time step for a Unix time in milliseconds. Always floors, never rounds. */
  function timeStep(nowMs, period) {
    return Math.floor(nowMs / 1000 / (period || 30));
  }

  function totp(keyBytes, nowMs, options) {
    options = options || {};
    return hotp(keyBytes, timeStep(nowMs, options.period), options);
  }

  function normalizeAlgorithm(a) {
    var key = String(a || 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (!ALGORITHMS[key]) throw new Error('Unsupported algorithm: ' + a);
    return key;
  }

  /**
   * Parse an otpauth:// URI (Key Uri Format).
   * Returns { ok, account: {...}, error }.
   */
  function parseOtpauth(text) {
    var s = String(text || '').trim();
    if (/^otpauth-migration:/i.test(s)) {
      return { ok: false, error: 'This is a Google Authenticator export link (otpauth-migration). It holds several accounts in a different format, which this tool does not read yet.' };
    }
    var m = s.match(/^otpauth:\/\/(totp|hotp)\/([^?#]*)(?:\?([^#]*))?/i);
    if (!m) return { ok: false, error: 'Not an otpauth:// link.' };

    var type = m[1].toLowerCase();
    var label = safeDecode(m[2]);
    var params = new URLSearchParams(m[3] || '');
    var issuer = params.get('issuer') || '';
    var account = label;
    var colon = label.indexOf(':');
    if (colon !== -1) {
      if (!issuer) issuer = label.slice(0, colon).trim();
      account = label.slice(colon + 1).trim();
    }

    var secret = params.get('secret') || '';
    var check = parseSecret(secret);
    if (!check.ok) return { ok: false, error: 'The link\'s secret is invalid. ' + check.error };

    var algorithm;
    try { algorithm = normalizeAlgorithm(params.get('algorithm') || 'SHA1'); }
    catch (e) { return { ok: false, error: e.message }; }

    var digits = parseInt(params.get('digits') || '6', 10);
    if (!(digits >= 6 && digits <= 8)) return { ok: false, error: 'Unsupported digits value: ' + params.get('digits') };

    var period = parseInt(params.get('period') || '30', 10);
    if (!(period >= 1 && period <= 3600)) return { ok: false, error: 'Unsupported period: ' + params.get('period') };

    var counter = 0;
    if (type === 'hotp') {
      if (!params.has('counter')) return { ok: false, error: 'HOTP links must include a counter.' };
      counter = parseInt(params.get('counter'), 10);
      if (!(counter >= 0)) return { ok: false, error: 'Invalid counter: ' + params.get('counter') };
    }

    return {
      ok: true,
      account: {
        type: type, issuer: issuer, account: account, secret: check.normalized,
        algorithm: algorithm, digits: digits, period: period, counter: counter
      }
    };
  }

  function safeDecode(s) {
    try { return decodeURIComponent(s); } catch (e) { return s; }
  }

  function buildOtpauth(a) {
    var label = a.issuer ? a.issuer + ':' + (a.account || '') : (a.account || '');
    var q = ['secret=' + a.secret];
    if (a.issuer) q.push('issuer=' + encodeURIComponent(a.issuer));
    if (a.algorithm && a.algorithm !== 'SHA1') q.push('algorithm=' + a.algorithm);
    if (a.digits && a.digits !== 6) q.push('digits=' + a.digits);
    if (a.type === 'hotp') q.push('counter=' + (a.counter || 0));
    else if (a.period && a.period !== 30) q.push('period=' + a.period);
    return 'otpauth://' + (a.type || 'totp') + '/' + encodeURIComponent(label).replace(/%3A/g, ':') + '?' + q.join('&');
  }

  // Test vectors from RFC 4226 Appendix D and RFC 6238 Appendix B.
  var ASCII = function (s) { return new TextEncoder().encode(s); };
  var SEED20 = '12345678901234567890';
  var VECTORS = [];
  ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489']
    .forEach(function (code, i) {
      VECTORS.push({ rfc: 'RFC 4226', type: 'HOTP', algorithm: 'SHA1', seed: SEED20, counter: i, digits: 6, expected: code });
    });
  var TOTP_TIMES = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000];
  var TOTP_EXPECTED = {
    SHA1: ['94287082', '07081804', '14050471', '89005924', '69279037', '65353130'],
    SHA256: ['46119246', '68084774', '67062674', '91819424', '90698825', '77737706'],
    SHA512: ['90693936', '25091201', '99943326', '93441116', '38618901', '47863826']
  };
  var TOTP_SEEDS = {
    SHA1: SEED20,
    SHA256: '12345678901234567890123456789012',
    SHA512: '1234567890123456789012345678901234567890123456789012345678901234'
  };
  Object.keys(TOTP_EXPECTED).forEach(function (alg) {
    TOTP_TIMES.forEach(function (t, i) {
      VECTORS.push({ rfc: 'RFC 6238', type: 'TOTP', algorithm: alg, seed: TOTP_SEEDS[alg], time: t, digits: 8, expected: TOTP_EXPECTED[alg][i] });
    });
  });

  function selfTest() {
    return Promise.all(VECTORS.map(function (v) {
      var key = ASCII(v.seed);
      var p = v.type === 'HOTP'
        ? hotp(key, v.counter, v)
        : totp(key, v.time * 1000, { digits: v.digits, algorithm: v.algorithm, period: 30 });
      return p.then(function (r) {
        return Object.assign({}, v, { actual: r.code, pass: r.code === v.expected });
      }, function (e) {
        return Object.assign({}, v, { actual: 'error: ' + e.message, pass: false });
      });
    }));
  }

  root.OTP = {
    parseSecret: parseSecret,
    base32Decode: base32Decode,
    base32Encode: base32Encode,
    randomSecret: randomSecret,
    hotp: hotp,
    totp: totp,
    timeStep: timeStep,
    parseOtpauth: parseOtpauth,
    buildOtpauth: buildOtpauth,
    VECTORS: VECTORS,
    selfTest: selfTest
  };
})(typeof window !== 'undefined' ? window : globalThis);
