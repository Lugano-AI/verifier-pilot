// Shared mocks for the Venice JS runners.
// - installNetworkGuard(): every real network API throws and is counted.
// - installFetchMock(handler): globalThis.fetch -> handler(url, init); calls are recorded.
// - pinNonce(callerRe): crypto.randomBytes(32) returns state.clientNonce when the
//   immediate caller's stack frame matches callerRe. Other calls stay random.
import crypto from 'node:crypto';
import { createRequire, syncBuiltinESMExports } from 'node:module';

const require = createRequire(import.meta.url);
export const state = { clientNonce: null, fetchCalls: [], blocked: [], pinnedCalls: 0 };

export function installNetworkGuard() {
  const deny = (what) => function () { state.blocked.push(what); throw new Error(`HARNESS: real network call blocked (${what})`); };
  for (const m of ['http', 'https']) { const mod = require(m); mod.request = deny(`${m}.request`); mod.get = deny(`${m}.get`); }
  const net = require('net'); net.connect = deny('net.connect'); net.createConnection = deny('net.createConnection');
  require('tls').connect = deny('tls.connect');
  require('dns').lookup = deny('dns.lookup');
  syncBuiltinESMExports();
}

export function installFetchMock(handler) {
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    const rec = { method: (init.method || 'GET').toUpperCase(), url: u, headers: init.headers || {}, body: init.body ?? null };
    state.fetchCalls.push(rec);
    return handler(rec);
  };
}

export function pinNonce(callerRe) {
  const real = crypto.randomBytes;
  crypto.randomBytes = function (size, cb) {
    if (size === 32 && !cb && state.clientNonce) {
      const caller = (new Error().stack.split('\n')[2] || '');
      if (callerRe.test(caller)) { state.pinnedCalls++; return Buffer.from(state.clientNonce, 'hex'); }
    }
    return real.call(crypto, size, cb);
  };
  syncBuiltinESMExports();
}

export const jsonResponse = (text, status = 200) =>
  new Response(text, { status, headers: { 'content-type': 'application/json' } });
