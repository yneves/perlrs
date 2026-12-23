// Web Worker running perlrs.wasm completely off the main UI thread.
// Supports instant termination + respawn if user code loops forever.

const enc = new TextEncoder();
const dec = new TextDecoder();

let instance = null;
let readyPromise = null;

async function ensureReady() {
  if (instance) return instance;
  if (readyPromise) return readyPromise;
  readyPromise = (async () => {
    const t0 = performance.now();
    const imports = {
      env: {
        perlrs_now_ms: () => Date.now(),
      },
    };
    const wasmUrl = new URL('./pkg/perlrs.wasm', self.location.href);
    const resp = await fetch(wasmUrl, { cache: 'no-cache' });
    if (!resp.ok) {
      throw new Error(`Failed to fetch ${wasmUrl.pathname} (${resp.status} ${resp.statusText})`);
    }
    let wasmFileBytes = Number(resp.headers.get('content-length')) || 0;
    let result;
    if (WebAssembly.instantiateStreaming) {
      try {
        result = await WebAssembly.instantiateStreaming(resp, imports);
      } catch (_err) {
        const fallback = await fetch(wasmUrl, { cache: 'no-cache' });
        const bytes = await fallback.arrayBuffer();
        wasmFileBytes = bytes.byteLength;
        result = await WebAssembly.instantiate(bytes, imports);
      }
    } else {
      const bytes = await resp.arrayBuffer();
      wasmFileBytes = bytes.byteLength;
      result = await WebAssembly.instantiate(bytes, imports);
    }
    instance = result.instance;
    const loadMs = Math.round((performance.now() - t0) * 10) / 10;
    const wasmBytes = instance.exports.memory ? instance.exports.memory.buffer.byteLength : 0;
    self.postMessage({ type: 'ready', loadMs, initialMemBytes: wasmBytes, wasmFileBytes });
    return instance;
  })();
  return readyPromise;
}

function runWasm(args, stdinStr, withDisasm) {
  const {
    memory,
    wasm_alloc,
    wasm_dealloc,
    wasm_run,
    wasm_result_ptr,
    wasm_result_len,
  } = instance.exports;

  const fullArgs = withDisasm ? ['--with-disasm', ...args] : args;
  const argBytes = enc.encode(fullArgs.join('\0'));
  const stdinBytes = enc.encode(stdinStr || '');

  const argsPtr = argBytes.length ? wasm_alloc(argBytes.length) : 0;
  if (argBytes.length) {
    new Uint8Array(memory.buffer, argsPtr, argBytes.length).set(argBytes);
  }
  const stdinPtr = stdinBytes.length ? wasm_alloc(stdinBytes.length) : 0;
  if (stdinBytes.length) {
    new Uint8Array(memory.buffer, stdinPtr, stdinBytes.length).set(stdinBytes);
  }

  const t0 = performance.now();
  try {
    wasm_run(argsPtr, argBytes.length, stdinPtr, stdinBytes.length);
  } finally {
    if (argBytes.length) wasm_dealloc(argsPtr, argBytes.length);
    if (stdinBytes.length) wasm_dealloc(stdinPtr, stdinBytes.length);
  }
  const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;

  const resPtr = wasm_result_ptr();
  const resLen = wasm_result_len();
  const jsonText = dec.decode(new Uint8Array(memory.buffer, resPtr, resLen));
  const payload = JSON.parse(jsonText);
  payload.elapsed_ms = elapsedMs;
  return payload;
}

self.onmessage = async (ev) => {
  const msg = ev.data;
  if (!msg) return;
  if (msg.type === 'init') {
    try {
      await ensureReady();
    } catch (err) {
      self.postMessage({ type: 'error', error: String(err) });
    }
    return;
  }
  if (msg.type === 'run') {
    const { id, args, stdin, withDisasm } = msg;
    try {
      await ensureReady();
      const payload = runWasm(args, stdin, Boolean(withDisasm));
      self.postMessage({ type: 'result', id, payload });
    } catch (err) {
      self.postMessage({
        type: 'result',
        id,
        payload: {
          exit_code: 255,
          stdout: '',
          stderr: `WASM runtime error: ${String(err)}\n`,
          disasm: null,
          stats: { allocs: 0, frees: 0, live: 0, peak_live: 0, cycles_collected: 0, cycle_runs: 0, destroys: 0, live_str_bytes: 0, regex_cache: 0 },
          elapsed_ms: 0,
        },
      });
    }
  }
};

// Kick off eager load immediately when worker boots.
ensureReady().catch((err) => {
  self.postMessage({ type: 'error', error: String(err) });
});
