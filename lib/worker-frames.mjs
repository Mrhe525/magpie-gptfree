import { StringDecoder } from "node:string_decoder";

export function isReceipt(value) {
  return typeof value === "string" && /^[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{12}$/i.test(value);
}

// Each line is one frame. Existing workers send a single bare result object.
export function createWorkerFrames({ maxBytes, onProgress, onResult, onError }) {
  let decoder = new StringDecoder("utf8");
  let fragments = [];
  let bytes = 0;
  let failed = false;

  function pushPart(part) {
    bytes += part.length;
    if (bytes > maxBytes) throw new Error("output_too_large");
    if (part.length) fragments.push(decoder.write(part));
  }
  function emit() {
    const text = (fragments.join("") + decoder.end()).trim();
    fragments = [];
    bytes = 0;
    decoder = new StringDecoder("utf8");
    if (!text) return;
    const frame = JSON.parse(text);
    const reqId = typeof frame?._req_id === "string" && frame._req_id ? frame._req_id : null;
    if (frame?.type === "progress") {
      if (["submitting", "receipt", "downloading"].includes(frame.phase)) {
        onProgress({ phase: frame.phase, ...(isReceipt(frame.receipt) ? { receipt: frame.receipt } : {}) }, reqId);
      }
      return;
    }
    const result = frame?.type === "result" ? frame.result : frame;
    if (!result || typeof result !== "object" || Array.isArray(result)) throw new Error("invalid_worker_output");
    onResult(result, reqId);
  }
  function fail(err) {
    failed = true;
    fragments = [];
    onError(err.message === "output_too_large" ? "output_too_large" : "invalid_worker_output");
  }
  return {
    push(chunk) {
      if (failed) return;
      try {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        let start = 0;
        for (let newline = buf.indexOf(10); newline >= 0; newline = buf.indexOf(10, start)) {
          pushPart(buf.subarray(start, newline));
          emit();
          start = newline + 1;
        }
        pushPart(buf.subarray(start));
      } catch (err) { fail(err); }
    },
    end() {
      if (!failed && bytes > 0) {
        try { emit(); } catch (err) { fail(err); }
      }
    },
  };
}
