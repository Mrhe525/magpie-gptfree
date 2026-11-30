// Observe bytes only as the consumer reads them. A second branch of the stream
// would prefetch and buffer data after the consumer has stopped reading.
export function observeChatResponse(response, store, id, signal) {
  const reader = response.body?.getReader();
  if (!reader) return response;
  let first = false;
  let completed = false;
  let controller;
  let prefix = "";
  const decoder = new TextDecoder();
  const sse = (response.headers.get("content-type") || "").includes("text/event-stream");
  let streamFailed = false;
  let writes = Promise.resolve();
  function record(fn) { writes = writes.then(fn).catch(() => {}); }
  function inspect(chunk) {
    if (!sse || (!chunk?.length)) return;
    prefix += decoder.decode(chunk, { stream: true });
    const lines = prefix.split(/\n/);
    prefix = lines.pop();
    if (prefix.length > 65536) prefix = prefix.slice(-8192);
    for (const line of lines) {
      if (!line.startsWith("data:")) continue;
      let event;
      try { event = JSON.parse(line.slice(5)); } catch { continue; }
      if (["error", "response.failed", "response.incomplete"].includes(event?.type)) streamFailed = true;
      if (!first && typeof event?.delta === "string" && event.delta.length &&
          ["response.output_text.delta", "response.refusal.delta", "response.function_call_arguments.delta"].includes(event.type)) {
        first = true;
        record(() => store.markFirstChunk(id));
      }
    }
  }
  function finish(status, code) {
    if (completed) return writes;
    completed = true;
    signal?.removeEventListener("abort", abort);
    record(() => store.finish(id, { status, code }));
    return writes;
  }
  function abort() {
    if (completed) return;
    const reason = signal?.reason ?? new DOMException("Aborted", "AbortError");
    finish("cancelled", "cancelled");
    reader.cancel(reason).catch(() => {});
    controller?.error(reason);
  }
  const body = new ReadableStream({
    start(c) {
      controller = c;
      if (signal?.aborted) abort();
      else signal?.addEventListener("abort", abort, { once: true });
    },
    async pull(c) {
      try {
        const next = await reader.read();
        if (completed) return;
        if (next.done) {
          await finish(streamFailed ? "failed" : "complete", streamFailed ? "stream_failed" : undefined);
          c.close();
        } else {
          inspect(next.value);
          c.enqueue(next.value);
        }
      } catch (err) {
        if (completed) return;
        await finish("failed", "stream_failed");
        c.error(err);
      }
    },
    async cancel(reason) {
      await Promise.allSettled([reader.cancel(reason), finish("cancelled", "cancelled")]);
    },
  }, { highWaterMark: 0 });
  return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
}
