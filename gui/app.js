// GUI runs in Magpie's sandboxed frame, with a fresh in-memory capability
// sent on every request. Never write input secrets into persistent browser
// storage, query strings, logs, or plugin options.
(() => {
  const $ = (id) => document.getElementById(id);
  const session = document.querySelector('meta[name="gptfree-session"]')?.content || "";
  const labels = {
    standard: "邮箱 + 密码 + 2FA",
    mail_link: "附邮箱链接",
    access_token: "附带 JWT Token",
  };
  const tokenLabels = {
    expired: "Token 过期 · 将自动重登",
    unexpired_unverified: "Token 待服务器验证",
    unknown: "Token 有效期未知",
    not_yet_valid: "Token 尚未生效",
  };
  const poolTokenBadges = {
    unexpired_unverified: { cls: "good", text: "Token 有效（待请求确认）" },
    expired: { cls: "warn", text: "Token 已过期（会自动重登）" },
    missing: { cls: "bad", text: "无可用 Token" },
    unknown: { cls: "warn", text: "Token 状态未知" },
    not_yet_valid: { cls: "warn", text: "Token 尚未生效" },
    invalid: { cls: "bad", text: "Token 格式异常" },
  };
  const stateLabels = {
    authorizing: "正在授权",
    added: "导入成功",
    token_reused: "Token 已验证复用",
    token_expired: "Token 过期",
    token_needs_oauth: "需要 OAuth",
    token_unverified: "需要验证",
    mail_link_ignored: "邮箱链接已识别",
    failed: "授权失败",
  };
  let preview = null, previewSource = "", lastSeq = 0, polling = null, busy = false, poolBusy = false, checkingDraft = false, activeTab = "import";
  let lastStatsData = null, lastPoolData = null, lastLogEvents = [], statsFilter = "available", statsQuotaSort = "desc";
  let poolSearch = "", statsSearch = "", logSearch = "", policyDirty = false;
  const selectedPoolIds = new Set();
  const jobStates = new Map();
  const rowMessages = new Map();
  // Magpie restarts its plugin host about once an hour (community plugin
  // auto-update). The page outlives that restart, so a request can be refused
  // with an expired page capability. Instead of leaving an error banner for the
  // rest of the session, reload the page once and let it open a fresh one.
  let reconnecting = false;
  function isSessionExpired(message) {
    return /session expired|会话已过期|session/i.test(String(message || ""));
  }
  function reconnectOnce() {
    if (reconnecting) return;
    reconnecting = true;
    notice("插件服务刚刚重启，正在自动重新连接…");
    setTimeout(() => location.reload(), 350);
  }

  function el(tag, className, content) {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (content != null) n.textContent = String(content);
    return n;
  }
  function notice(message, error = false) {
    const n = $("notice");
    n.textContent = message;
    n.className = "notice" + (error ? " error" : "");
  }
  function hidden(id, yes) { $(id).classList.toggle("hidden", yes); }
  function countTextLines(text) {
    let lines = 0;
    for (const raw of String(text || "").split(/\r?\n/)) {
      const s = raw.trim();
      if (s && !s.startsWith("#") && !s.startsWith("//")) lines++;
    }
    return lines;
  }
  function updateLineCounter() {
    const n = countTextLines($("pasteAccounts").value);
    $("lineCount").textContent = n + " 行有效文本";
  }
  async function api(route, data = undefined) {
    const opts = {
      method: data === undefined ? "GET" : "POST",
      headers: { "X-GPTFree-Session": session },
      cache: "no-store",
      credentials: "omit",
    };
    if (data !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(data);
    }
    let response;
    try { response = await fetch("api/" + route, opts); }
    catch { throw new Error("无法连接本地导入服务，请重新打开 Magpie 插件页面"); }
    let json;
    try { json = await response.json(); }
    catch { throw new Error("本地服务返回无效响应"); }
    if (!response.ok) {
      const error = new Error(json.error || "操作失败");
      error.status = response.status;
      if (response.status === 403 && isSessionExpired(json.error)) reconnectOnce();
      throw error;
    }
    return json;
  }
  function hasDraftChanges() {
    return $("pasteAccounts").value !== previewSource;
  }
  function canStartImport() {
    return $("consent").checked && !!$("pasteAccounts").value.trim();
  }
  function setBusy(next) {
    busy = next;
    $("selectFile").disabled = busy;
    $("fileInput").disabled = busy;
    $("checkPaste").disabled = busy;
    $("clearPaste").disabled = busy;
    $("pasteAccounts").disabled = busy;
    $("skipInvalid").disabled = busy;
    $("proxyInput").disabled = busy;
    $("consent").disabled = busy;
    $("dropzone").classList.toggle("disabled", busy);
    $("startButton").disabled = busy || !canStartImport();
  }
  function renderPreview(rows) {
    const tbody = $("previewRows");
    const nodes = [];
    for (const row of rows) {
      const tr = document.createElement("tr");
      tr.dataset.line = row.line;
      const status = jobStates.get(row.line);
      const cols = [
        "#" + row.line, row.email,
        labels[row.format] || row.format,
        status ? stateLabels[status] || status :
          row.tokenState ? tokenLabels[row.tokenState] || "待验证" : "等待导入",
      ];
      for (const [i, val] of cols.entries()) {
        const td = el("td", i === 3 ? "status-cell" : "", val);
        tr.append(td);
      }
      nodes.push(tr);
    }
    tbody.replaceChildren(...nodes);
  }
  function renderValidation() {
    $("counts").textContent = preview.count + " 条有效 · " +
      preview.duplicates + " 条重复 · " + preview.errors.length + " 条错误";
    const box = $("validation");
    box.replaceChildren();
    if (preview.errors.length) {
      box.append(el("strong", "",
        "以下行存在格式错误，请直接在上方文本框修改对应行，或勾选「跳过格式错误行，仅导入有效账号」："));
      const ul = el("ul");
      for (const e of preview.errors.slice(0, 20))
        ul.append(el("li", "", "第 " + e.line + " 行：" + e.reason));
      box.append(ul);
      hidden("validation", false);
    } else hidden("validation", true);
    renderPreview(preview.rows);
    hidden("previewBox", false);
    setBusy(busy);
  }
  async function previewText(text, sourceLabel = "文本框内容") {
    if (!text || !text.trim()) {
      notice("请先选择 TXT 文件或在文本框输入账号列表", true);
      return false;
    }
    if (new TextEncoder().encode(text).length > 1024 * 1024) {
      notice("账号列表超过 1 MiB，请分批导入", true);
      return false;
    }
    const wasBusy = busy;
    setBusy(true);
    hidden("progressBox", true);
    jobStates.clear();
    preview = null;
    previewSource = text;
    try {
      const data = await api("preview", { text });
      preview = data;
      renderValidation();
      if (data.errors.length && !$("skipInvalid").checked) {
        notice(sourceLabel + " 已加载到文本框（发现 " + data.errors.length + " 行格式错误）：可直接编辑修改后继续，或勾选「跳过格式错误行」", true);
      } else if (data.errors.length) {
        notice(sourceLabel + " 已解析：" + data.count + " 条有效（已选择跳过 " + data.errors.length + " 条错误行），可点击「导入并授权入池」");
      } else {
        notice(sourceLabel + " 已解析（" + data.count + " 条有效），可继续在文本框微调或点击「导入并授权入池」");
      }
      return true;
    } catch (err) {
      hidden("previewBox", true);
      notice(err.message, true);
      return false;
    } finally { setBusy(wasBusy); }
  }
  async function loadText(file) {
    if (busy || !file) return;
    if (file.size > 1024 * 1024) {
      notice("请选择小于 1 MiB 的 TXT 文件", true);
      return;
    }
    if (!/\.txt$/i.test(file.name) && file.type !== "text/plain") {
      notice("请使用 TXT 文件", true);
      return;
    }
    $("fileName").textContent = file.name + " · " + Math.ceil(file.size / 1024) + " KiB（已填入下方文本框，可直接编辑）";
    const text = await file.text();
    // Put loaded file text straight into the editable textarea so malformed lines
    // can be inspected and corrected without re-uploading.
    $("pasteAccounts").value = text;
    updateLineCounter();
    $("pasteAccounts").focus();
    await previewText(text, "TXT 文件");
  }
  function addEvent(entry) {
    const div = el("div", "event");
    div.append(el("span", "event-dot " + entry.state));
    div.append(el("span", "event-account", "第 " + entry.line + " 行 · " + entry.email));
    div.append(el("span", "event-state", stateLabels[entry.state] || entry.state));
    if (entry.reason) div.append(el("span", "event-reason", entry.reason));
    $("events").prepend(div);
    if ($("events").children.length > 100) $("events").lastElementChild.remove();
    if (entry.line) jobStates.set(entry.line, entry.state);
  }
  async function status() {
    let info;
    try { info = await api("status"); }
    catch (err) { stopPolling(); notice(err.message, true); return; }
    if (info.state === "idle") return;
    const incoming = info.events || [];
    if (incoming.length && incoming.at(-1).seq < lastSeq) {
      $("events").replaceChildren();
      lastSeq = 0;
    }
    for (const entry of incoming.filter((event) => event.seq > lastSeq)) addEvent(entry);
    if (incoming.length) lastSeq = incoming.at(-1).seq;
    if (preview?.rows) renderPreview(preview.rows);
    hidden("progressBox", false);
    if (info.state === "running") {
      setBusy(true);
      if (!polling) polling = setInterval(status, 850);
    }
    $("doneCount").textContent = String(info.done || 0);
    $("addedCount").textContent = String(info.result?.added ?? info.added ?? 0);
    $("reusedCount").textContent = String(info.result?.reused ?? info.reused ?? 0);
    $("failedCount").textContent = String(info.result?.failed ?? info.failed ?? 0);
    const percent = Math.round((info.done || 0) / Math.max(1, info.total) * 100);
    $("progressFill").style.width = percent + "%";
    $("progressTrack").setAttribute("aria-valuenow", String(percent));
    $("progressCaption").textContent = (info.done || 0) + " / " + info.total + " · " +
      ({ running: "正在导入", completed: "已完成", canceled: "已取消", error: "导入异常" }[info.state] || "");
    if (info.state !== "running") {
      stopPolling();
      setBusy(false);
      hidden("cancelButton", true);
      hidden("againButton", false);
      await loadPool();
      if (activeTab === "stats") await loadStats();
      if (info.state === "completed") {
        const added = info.result?.added ?? info.added ?? 0;
        const failed = info.result?.failed ?? info.failed ?? 0;
        const skipped = info.result?.invalid ?? 0;
        const providerCount = info.providerCount ?? added;
        if (info.providerConnected === true)
          notice(`导入完成：本次新增/更新 ${added} 个账号（失败 ${failed}${skipped ? `，已跳过错误行 ${skipped}` : ""}），当前已有 ${providerCount} 个账号独立入驻 Magpie Providers`);
        else if (info.providerConnected === false)
          notice(info.message || "账号已入池，但连接 Magpie 号池失败；请检查插件状态", true);
        else
          notice("批量处理完成，可在「我的账号池」与「额度统计」查看账号与详细状态；没有可用账号时不会连接供应商");
      } else notice(info.message || "批量导入已停止，未完成的账号可稍后重试", true);
    }
  }
  function stopPolling() {
    if (polling) clearInterval(polling);
    polling = null;
  }
  async function begin() {
    if (busy || !$("consent").checked) return;
    const text = $("pasteAccounts").value;
    const skipInvalid = $("skipInvalid").checked;
    if (!text.trim()) {
      notice("请先选择 TXT 文件或在文本框输入账号", true);
      return;
    }
    if (hasDraftChanges() || !preview) {
      const ok = await previewText(text, "当前编辑文本");
      if (!ok) return;
    }
    if (!preview || !preview.count) {
      notice("没有可导入的有效账号，请检查文本框内容", true);
      return;
    }
    if (preview.errors.length && !skipInvalid) {
      $("previewBox").scrollIntoView({ behavior: "smooth", block: "nearest" });
      notice("仍有 " + preview.errors.length + " 行格式错误：请直接在上方文本框修改，或勾选「跳过格式错误行，仅导入有效账号」", true);
      return;
    }
    setBusy(true);
    jobStates.clear();
    lastSeq = 0;
    $("events").replaceChildren();
    hidden("progressBox", false);
    hidden("againButton", true);
    hidden("cancelButton", false);
    $("progressFill").style.width = "0%";
    try {
      await api("start", {
        mode: "pool",
        consent: true,
        skipInvalid,
        proxy: $("proxyInput").value.trim(),
      });
      $("progressBox").scrollIntoView({ behavior: "smooth", block: "nearest" });
      stopPolling();
      await status();
      notice("已开始 DSH 风格后台 HTTP 批量登录；成功账号将逐个独立同步到 Magpie Providers 供多账号使用");
    } catch (err) {
      setBusy(false);
      hidden("progressBox", true);
      notice(err.message, true);
    }
  }
  async function cancel() {
    try {
      await api("cancel", {});
      $("cancelButton").disabled = true;
      $("cancelButton").textContent = "正在停止…";
      notice("已请求停止；当前账号的授权操作正在取消");
    } catch (err) { notice(err.message, true); }
  }
  function formatTime(iso, prefix = "更新于 ") {
    if (!iso) return "";
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? "" : prefix + d.toLocaleString();
  }
  function accountQuotaStatus(account) {
    return account.quotaStatus || "unchecked";
  }
  function quotaBadgeInfo(account) {
    const labels = {
      available: "可提交", available_unknown: "可提交 · 额度未知", limited: "额度已用尽",
      recheck: "待复查", cooldown: "网络冷却中", needs_renew: "需网页授权",
      unchecked: "缺少生图能力验证", error: "查询失败",
    };
    const statusLabel = labels[account.state] || "待检测";
    const details = [statusLabel];
    if (account.quotaOmitted) details.push("上游未提供");
    if (account.observedRemaining != null) {
      details.push(`上次实测 ${account.observedRemaining} ${formatTime(account.lastConfirmedAt)}`);
    }
    if (account.estimatedRemaining != null && account.estimatedRemaining !== account.observedRemaining) {
      details.push(`本机估算 ${account.estimatedRemaining}`);
    }
    if (account.quotaError) details.push("查询失败");
    if (account.quotaResetAt) details.push(formatTime(account.quotaResetAt, "上游重置 "));
    if (account.nextCheckAt && account.nextCheckAt !== account.quotaResetAt) {
      details.push(formatTime(account.nextCheckAt, "计划复查 "));
    }
    const title = details.join(" · ");
    return { cls: account.canGenerate ? "good" : "warn", pillText: title, statusLabel,
      quotaCell: title, title };
  }
  function setPoolBusyState(next) {
    poolBusy = next;
    const hasRows = !!$("poolList")?.querySelector(".account-row");
    $("refreshAllPool").disabled = poolBusy || !hasRows;
    if ($("cleanupInvalidPool")) $("cleanupInvalidPool").disabled = poolBusy || !hasRows;
    if ($("cleanupInvalidStats")) $("cleanupInvalidStats").disabled = poolBusy || !hasRows;
    if ($("syncProviders")) $("syncProviders").disabled = poolBusy;
    if ($("refreshStatsQuota")) $("refreshStatsQuota").disabled = poolBusy || !hasRows;
    if ($("refreshLimitedQuota")) {
      const limitedCount = Number(lastStatsData?.quotaStats?.limited ?? 0);
      $("refreshLimitedQuota").disabled = poolBusy || limitedCount === 0;
    }
    if ($("reloadStats")) $("reloadStats").disabled = poolBusy;
  }
  let maintPollTimer = null;
  let activeMaintJobId = null;

  function stopMaintPolling() {
    if (maintPollTimer) {
      clearTimeout(maintPollTimer);
      maintPollTimer = null;
    }
  }

  function renderMaintenanceProgress(job) {
    const box = $("maintProgressBox");
    if (!box) return;
    if (!job || job.state === "idle") {
      box.classList.add("hidden");
      return;
    }
    const isRunning = job.state === "running";
    box.classList.remove("hidden");
    const pct = job.total > 0 ? Math.min(100, Math.round((job.done / job.total) * 100)) : 100;
    const title = job.mode === "cleanup"
      ? (isRunning ? "正在后台检测并清理封禁失效号…" : job.state === "canceled" ? "失效号清理已停止" : "失效号清理完成")
      : job.quotaOnly
        ? (isRunning ? "正在后台并发检测生图额度…" : job.state === "canceled" ? "额度检测已停止" : "额度检测完成")
        : (isRunning ? "正在后台并发检测并刷新授权…" : job.state === "canceled" ? "批量检测已停止" : "批量检测完成");
    $("maintTitle").textContent = title;
    const detailBits = [`${job.done} / ${job.total} (${pct}%)`];
    if (job.mode === "cleanup") {
      detailBits.push(`清理 ${job.removed || 0}`, `恢复 ${job.recovered || 0}`, `保留 ${job.kept || 0}`);
    } else if (job.quotaOnly) {
      detailBits.push(`已更新 ${job.quotaChecked || 0}`, `失败 ${job.failed || 0}`);
    } else {
      detailBits.push(`有效 ${job.valid || 0}`, `续期 ${job.renewed || 0}`, `失败 ${job.failed || 0}`);
    }
    $("maintMeta").textContent = detailBits.join(" · ");
    const fill = $("maintProgressFill");
    if (fill) fill.style.width = pct + "%";
    const track = $("maintProgressTrack");
    if (track) track.setAttribute("aria-valuenow", String(pct));
    const cancelBtn = $("maintCancelBtn");
    if (cancelBtn) {
      cancelBtn.classList.toggle("hidden", !isRunning);
      cancelBtn.disabled = !isRunning;
    }
    const lastEv = Array.isArray(job.events) && job.events.length ? job.events[job.events.length - 1] : null;
    const lastText = lastEv
      ? (job.mode === "cleanup"
        ? `最近处理：${lastEv.email || ""} · ${lastEv.action === "removed" ? "已移除封禁号" : lastEv.action === "recovered" ? "已恢复" : "保留"}${lastEv.reason ? `（${lastEv.reason}）` : ""}`
        : `最近处理：${lastEv.email || ""} · ${lastEv.quotaOk === true ? `剩余额度 ${lastEv.imageQuota ?? "未知"}` : lastEv.status === "renewed" ? "已续期" : lastEv.status === "valid" ? "有效" : `失败（${lastEv.reason || "异常"}）`}`)
      : (job.message || "");
    if ($("maintLastEvent")) $("maintLastEvent").textContent = lastText;
  }

  function applyRefreshResults(results, quotaOnly) {
    for (const item of results || []) {
      if (quotaOnly) {
        if (item.quotaOk) {
          rowMessages.set(item.id, "最新生图额度：剩余 " + (item.imageQuota ?? "上游未提供"));
        } else {
          rowMessages.set(item.id, "额度查询失败：" + (item.quotaError || item.reason || "请检查代理或网络"));
        }
      } else if (item.status === "valid") {
        rowMessages.set(
          item.id,
          item.quotaOk === true
            ? "上次检测：Token 有效 · 生图额度 " + (item.imageQuota ?? "上游未提供")
            : item.quotaOk === false
              ? "Token 有效 · 额度查询失败：" + (item.quotaError || "请检查代理")
              : "上次检测：有效可用",
        );
      } else if (item.status === "renewed") {
        rowMessages.set(
          item.id,
          item.quotaOk === true
            ? "已续期 Token · 生图额度 " + (item.imageQuota ?? "上游未提供")
            : item.quotaOk === false
              ? "已续期 Token · 额度查询失败：" + (item.quotaError || "请检查代理")
              : "上次刷新：已重新授权并更新 Token",
        );
      } else {
        rowMessages.set(item.id, "上次刷新失败：" + (item.reason || "请检查网络或账号状态"));
      }
    }
  }

  function showRefreshNotice(res, { quotaOnly = false, limitedOnly = false, canceled = false } = {}) {
    if (canceled) {
      notice(`后台检测已停止：已处理 ${res.done ?? res.total ?? 0} 个账号`);
      return;
    }
    if (quotaOnly) {
      if (limitedOnly && (res.total ?? 0) === 0) {
        notice("当前没有限流账号需要检测");
      } else if (res.failed > 0 && res.quotaChecked === 0) {
        const detail = res.results?.[0]?.quotaError || res.results?.[0]?.reason || "请检查代理或账号状态";
        notice("额度检测失败：" + res.failed + " 个账号查询失败（" + detail + "）", true);
      } else {
        const totalQ = res.quotaStats?.totalQuota ?? 0;
        const scopeText = limitedOnly ? "限流账号检测完成" : "额度检测完成";
        notice(`${scopeText}：已更新 ${res.quotaChecked ?? (res.valid + res.renewed)} 个账号 · 当前可用总剩余额度 ${totalQ}${res.failed ? ` · 失败 ${res.failed} 个` : ""}`);
      }
    } else if (res.failed > 0 && res.renewed === 0 && res.valid === 0) {
      notice("检测完成：" + res.failed + " 个账号刷新失败，请检查代理或账号状态", true);
    } else if (res.quotaFailed > 0) {
      notice(`检测完成：有效 ${res.valid} · 续期 ${res.renewed}（其中 ${res.quotaFailed} 个账号生图额度查询失败，请检查 chatgpt.com 代理连通性）`);
    } else {
      const extra = res.quotaChecked > 0 ? ` · 生图总剩余额度 ${res.quotaStats?.totalQuota ?? 0}` : "";
      notice(`检测完成：有效 ${res.valid} 个 · 续期 ${res.renewed} 个 · 失败 ${res.failed} 个${extra}`);
    }
  }

  async function pollMaintenanceStatus({ resumeOnly = false } = {}) {
    stopMaintPolling();
    try {
      const job = await api("maintenance/status");
      if (!job || job.state === "idle") {
        if (!resumeOnly) setPoolBusyState(false);
        return;
      }
      if (resumeOnly && job.state !== "running") return;
      activeMaintJobId = job.id;
      renderMaintenanceProgress(job);
      if (job.state === "running") {
        setPoolBusyState(true);
        maintPollTimer = setTimeout(() => { void pollMaintenanceStatus(); }, 500);
        return;
      }
      activeMaintJobId = null;
      setPoolBusyState(false);
      if (job.mode === "cleanup") {
        for (const item of job.keptAccounts || []) {
          rowMessages.set(item.id, "保留原因：" + (item.reason || "非封号错误"));
        }
        if (activeTab === "stats") await loadStats();
        else await loadPool();
        if (job.state === "canceled") {
          notice(`失效号清理已停止：已检测 ${job.done} 个 · 已移除 ${job.removed} 个`);
        } else if (job.state === "error") {
          notice(job.message || "失效号检测任务失败", true);
        } else if (job.removed > 0) {
          notice(`清理完成（检测 ${job.done} 个）：已移除 ${job.removed} 个封禁/停用失效号${job.recovered ? ` · 恢复 ${job.recovered} 个` : ""} · 保留 ${job.kept} 个`);
        } else if (job.recovered > 0) {
          notice(`检测完成（检测 ${job.done} 个）：未发现封禁失效号，自动恢复 ${job.recovered} 个账号`);
        } else {
          notice(`检测完成（检测 ${job.done} 个）：未发现 OpenAI 封禁/停用失效号，全部保留`);
        }
      } else {
        applyRefreshResults(job.results || [], job.quotaOnly === true);
        if (activeTab === "stats") await loadStats();
        else await loadPool();
        if (job.state === "error") {
          notice(job.message || "后台检测任务失败", true);
        } else {
          showRefreshNotice(job, {
            quotaOnly: job.quotaOnly === true,
            limitedOnly: job.limitedOnly === true,
            canceled: job.state === "canceled",
          });
        }
      }
      setTimeout(() => {
        if (!activeMaintJobId) $("maintProgressBox")?.classList.add("hidden");
      }, 6000);
    } catch (err) {
      if (!resumeOnly) {
        setPoolBusyState(false);
        notice(err.message, true);
      }
    }
  }

  async function cancelMaintenanceJob() {
    try {
      if ($("maintCancelBtn")) $("maintCancelBtn").disabled = true;
      await api("maintenance/cancel", {});
      notice("正在停止后台检测任务…");
    } catch (err) {
      notice(err.message, true);
    }
  }

  async function refreshAccounts(payload) {
    if (poolBusy || busy) return;
    setPoolBusyState(true);
    try {
      const proxy = ($("poolProxyInput").value || $("statsProxyInput")?.value || $("proxyInput").value || "").trim();
      const quotaOnly = payload?.quotaOnly === true;
      // Batch refreshes run asynchronously with 5x concurrency + live progress bar to avoid reverse-proxy timeouts.
      if (payload?.all === true || payload?.limitedOnly === true) {
        const started = await api("accounts/refresh/start", { ...payload, proxy });
        if (started.state === "completed" && started.total === 0) {
          setPoolBusyState(false);
          notice(payload?.limitedOnly ? "当前没有限流账号需要检测" : "号池暂无账号");
          return;
        }
        await pollMaintenanceStatus();
        return;
      }
      const res = await api("accounts/refresh", { ...payload, proxy });
      applyRefreshResults(res.results || [], quotaOnly);
      if (activeTab === "stats") {
        await loadStats();
      } else {
        await loadPool();
      }
      showRefreshNotice(res, { quotaOnly, limitedOnly: payload?.limitedOnly === true });
      setPoolBusyState(false);
    } catch (err) {
      notice(err.message, true);
      setPoolBusyState(false);
    }
  }
  async function cleanupInvalidAccounts() {
    if (poolBusy || busy) return;
    setPoolBusyState(true);
    try {
      const proxy = ($("poolProxyInput").value || $("statsProxyInput")?.value || $("proxyInput").value || "").trim();
      const started = await api("accounts/cleanup-invalid/start", { proxy });
      if (started.state === "completed" && started.total === 0) {
        setPoolBusyState(false);
        notice("号池暂无账号需要检测");
        return;
      }
      await pollMaintenanceStatus();
    } catch (err) {
      notice(err.message, true);
      setPoolBusyState(false);
    }
  }
  async function syncProvidersNow() {
    if (poolBusy || busy) return;
    setPoolBusyState(true);
    try {
      const res = await api("sync", {});
      await loadPool();
      if (res.connected)
        notice(`已将 ${res.count} 个账号分别同步到 Magpie Providers，可在 Providers 中独立勾选、设为首选与轮询`);
      else
        notice("当前号池暂无可用账号，已清理 Providers 中的空号池条目");
    } catch (err) {
      notice(err.message, true);
    } finally {
      setPoolBusyState(false);
    }
  }
  async function loadPendingDraft() {
    if (busy || checkingDraft) return;
    checkingDraft = true;
    try {
      const draft = await api("draft");
      if (!draft?.hasDraft || typeof draft.text !== "string" || busy) return;
      tab("import");
      $("pasteAccounts").value = draft.text;
      $("fileName").textContent = (draft.filename || "accounts.txt") + "（已预加载，可直接在下方编辑修正）";
      updateLineCounter();
      await previewText(draft.text, "预加载的 TXT 文件");
      $("pasteAccounts").focus();
    } catch {
      // Ignore transient errors when polling pending drafts.
    } finally {
      checkingDraft = false;
    }
  }
  const statsFilterLabels = {
    all: "当前账号",
    available: "可用账号",
    limited: "限流账号",
    problematic: "异常 / 临期账号",
  };
  function isProblematicAccount(account) {
    if (!account) return false;
    if (account.deactivated === true) return true;
    if (account.state === "needs_renew" || account.state === "error" || account.state === "cooldown") return true;
    if (account.tokenState && account.tokenState !== "unexpired_unverified") return true;
    if (typeof account.tokenExpiresInHours === "number" && account.tokenExpiresInHours <= 24) return true;
    if ((account.recentCalls || 0) >= 5 && typeof account.recentSuccessRate === "number") {
      return account.recentSuccessRate < 60;
    }
    const totalCalls = (account.successCalls || 0) + (account.failCalls || 0);
    if (totalCalls >= 5 && typeof account.successRate === "number" && account.successRate < 60) return true;
    return false;
  }
  function formatExpiryBadge(account) {
    if (typeof account?.tokenExpiresInHours !== "number" || !Number.isFinite(account.tokenExpiresInHours)) {
      return null;
    }
    const hrs = account.tokenExpiresInHours;
    if (hrs <= 0) return { cls: "expiry-expired", text: "Token 已过期", title: account.tokenExpiresAt ? formatTime(account.tokenExpiresAt, "过期于 ") : "" };
    if (hrs <= 24) return { cls: "expiry-soon", text: `临期 ${Math.max(1, Math.round(hrs))}h`, title: account.tokenExpiresAt ? formatTime(account.tokenExpiresAt, "到期于 ") : "" };
    const days = Math.floor(hrs / 24);
    if (hrs <= 72) return { cls: "expiry-soon", text: `剩 ${days} 天`, title: account.tokenExpiresAt ? formatTime(account.tokenExpiresAt, "到期于 ") : "" };
    return { cls: "neutral", text: `剩 ${days} 天`, title: account.tokenExpiresAt ? formatTime(account.tokenExpiresAt, "到期于 ") : "" };
  }
  async function exportAccounts(scope = "all", format = "csv") {
    try {
      const url = `api/accounts/export?scope=${encodeURIComponent(scope)}&format=${encodeURIComponent(format)}`;
      const res = await fetch(url, {
        headers: { "X-GPTFree-Session": session },
        cache: "no-store",
        credentials: "omit",
      });
      if (!res.ok) {
        let msg = "导出失败";
        try { msg = (await res.json())?.error || msg; } catch {}
        throw new Error(msg);
      }
      const text = await res.text();
      const count = res.headers.get("X-Export-Count") || "";
      const filename = `gpt-pool-${scope}-${new Date().toISOString().slice(0, 10)}.${format}`;
      let downloaded = false;
      try {
        const blob = new Blob([text], { type: format === "txt" ? "text/plain;charset=utf-8" : "text/csv;charset=utf-8" });
        const link = el("a");
        link.href = URL.createObjectURL(blob);
        link.download = filename;
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
        downloaded = true;
      } catch {}
      if (!downloaded && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        notice(`已复制脱敏清单到剪贴板${count ? `（共 ${count} 条）` : ""}`);
        return;
      }
      notice(`已导出脱敏账号清单 ${filename}${count ? `（共 ${count} 条，不含密码与 Token）` : ""}`);
    } catch (err) {
      notice("导出失败：" + err.message, true);
    }
  }
  function syncStatsControls(totalCount, visibleCount, problematicCount = 0) {
    const cards = document.querySelectorAll("#statsCards [data-stats-filter]");
    for (const card of cards) {
      const selected = card.dataset.statsFilter === statsFilter;
      card.classList.toggle("is-selected", selected);
      card.setAttribute("aria-pressed", selected ? "true" : "false");
    }
    const probBtn = $("statsProblematicBtn");
    if (probBtn) {
      const selected = statsFilter === "problematic";
      probBtn.classList.toggle("is-active-filter", selected);
      probBtn.setAttribute("aria-pressed", selected ? "true" : "false");
      probBtn.textContent = `异常 / 临期 (${problematicCount})`;
    }
    const sortLabels = {
      none: "排序：默认 ↕",
      desc: "剩余额度排序：从高到低 ↓",
      asc: "剩余额度排序：从低到高 ↑",
      failRate: "排序：失败率最高 ↓",
    };
    const sortIcons = { none: "↕", desc: "↓", asc: "↑", failRate: "!" };
    if ($("statsQuotaSortBtn")) {
      $("statsQuotaSortBtn").textContent = sortLabels[statsQuotaSort] || sortLabels.none;
    }
    if ($("statsQuotaSortIcon")) {
      $("statsQuotaSortIcon").textContent = sortIcons[statsQuotaSort] || "↕";
    }
    if ($("statsQuotaSortTh")) {
      $("statsQuotaSortTh").classList.toggle("is-sorted", statsQuotaSort !== "none");
    }
    if ($("statsTableSub")) {
      const filterName = statsFilterLabels[statsFilter] || statsFilterLabels.available;
      const countText = totalCount ? `当前显示「${filterName}」${visibleCount} / ${totalCount} 条 · ` : "";
      $("statsTableSub").textContent = `${countText}点击单行「检测额度」可向 chatgpt.com 刷新该账号最新生图额度`;
    }
  }
  function matchesAccountQuery(account, query) {
    const q = String(query || "").trim().toLowerCase();
    if (!q) return true;
    const hay = [
      account.email,
      account.slotLabel,
      account.slotTag,
      account.planType,
      account.state,
      account.quotaError,
      account.lastCallError,
    ].filter(Boolean).join(" ").toLowerCase();
    return hay.includes(q);
  }
  function filterAndSortStatsAccounts(accounts) {
    const list = Array.isArray(accounts) ? accounts : [];
    const filtered = list.filter((account) => {
      if (!matchesAccountQuery(account, statsSearch)) return false;
      if (statsFilter === "all") return true;
      if (statsFilter === "problematic") return isProblematicAccount(account);
      const status = accountQuotaStatus(account);
      if (statsFilter === "available") return status === "available";
      if (statsFilter === "limited") return status === "limited";
      return true;
    });
    if (statsQuotaSort === "none") return filtered;
    if (statsQuotaSort === "failRate") {
      const failMetrics = (account) => {
        const s = Number(account.successCalls || 0);
        const f = Number(account.failCalls || 0);
        const tot = s + f;
        return { tot, failRate: tot > 0 ? f / tot : -1, fails: f };
      };
      return filtered
        .map((account, index) => ({ account, index, ...failMetrics(account) }))
        .sort((a, b) => {
          if (a.failRate !== b.failRate) return b.failRate - a.failRate;
          if (a.fails !== b.fails) return b.fails - a.fails;
          return a.index - b.index;
        })
        .map((entry) => entry.account);
    }
    const quotaValue = (account) => (typeof account.imageQuota === "number" && Number.isFinite(account.imageQuota)
      ? account.imageQuota
      : null);
    return filtered
      .map((account, index) => ({ account, index }))
      .sort((a, b) => {
        const qa = quotaValue(a.account);
        const qb = quotaValue(b.account);
        if (qa === null && qb === null) return a.index - b.index;
        if (qa === null) return 1;
        if (qb === null) return -1;
        if (qa !== qb) {
          return statsQuotaSort === "desc" ? qb - qa : qa - qb;
        }
        return a.index - b.index;
      })
      .map((entry) => entry.account);
  }
  function renderStatsView(data) {
    lastStatsData = data || { quotaStats: {}, accounts: [] };
    const qs = lastStatsData?.quotaStats || {};
    const accounts = Array.isArray(lastStatsData?.accounts) ? lastStatsData.accounts : [];
    const totalAccounts = Number(qs.total ?? accounts.length ?? 0);
    const activeAccounts = Number(qs.active ?? 0);
    const limitedAccounts = Number(qs.limited ?? 0);
    const uncheckedAccounts = Number(qs.unchecked ?? 0);
    const erroredAccounts = Number(qs.errored ?? 0);
    const needsRenewAccounts = Number(qs.needsRenew ?? 0);
    const totalQuota = Number(qs.totalQuota ?? 0);
    const totalSuccess = Number(qs.totalSuccess ?? 0);
    const totalFail = Number(qs.totalFail ?? 0);

    $("statTotalAccounts").textContent = String(totalAccounts);
    $("statActiveAccounts").textContent = String(activeAccounts);
    $("statLimitedAccounts").textContent = String(limitedAccounts);
    $("statTotalQuota").textContent = (totalAccounts && qs.checked === 0 && totalQuota === 0)
      ? (erroredAccounts > 0 ? "—" : "待检测")
      : String(totalQuota);
    $("statTotalSuccess").textContent = String(totalSuccess);
    $("statTotalFail").textContent = String(totalFail);
    $("statQuotaNote").textContent = `已知可用合计 ${totalQuota} · 额度未知 ${qs.unknown ?? 0} 个（可提交 ${qs.availableUnknown ?? 0} 个）`;
    $("statsMeta").textContent = totalAccounts
      ? `共 ${totalAccounts} 个账号 · 可用 ${activeAccounts} · 限流 ${limitedAccounts} · 待检测 ${uncheckedAccounts}${needsRenewAccounts ? ` · 待续期/重授权 ${needsRenewAccounts}` : ""}${erroredAccounts ? ` · 查询失败 ${erroredAccounts}` : ""}`
      : "号池暂无账号 · 请先在「批量导入」添加账号";

    if ($("refreshStatsQuota")) {
      $("refreshStatsQuota").disabled = poolBusy || !accounts.length;
    }
    if ($("cleanupInvalidStats")) {
      $("cleanupInvalidStats").disabled = poolBusy || !accounts.length;
    }
    if ($("refreshLimitedQuota")) {
      $("refreshLimitedQuota").disabled = poolBusy || limitedAccounts === 0;
      $("refreshLimitedQuota").textContent = limitedAccounts > 0
        ? `一键检测限流账号 (${limitedAccounts})`
        : "一键检测限流账号";
    }

    const hint = $("statsHint");
    if (!accounts.length) {
      hint.classList.add("hidden");
      hint.textContent = "";
    } else if (erroredAccounts > 0 && activeAccounts === 0) {
      hint.classList.remove("hidden");
      hint.textContent = "部分或全部账号查询生图额度失败：登录走 auth.openai.com，而生图额度查询需访问 chatgpt.com。请确认本机 HTTP(S) 代理可访问 chatgpt.com 后点击「刷新全部额度」。";
    } else if (uncheckedAccounts > 0) {
      hint.classList.remove("hidden");
      hint.textContent = `当前有 ${uncheckedAccounts} 个账号尚未获取 chatgpt.com 生图额度，可点击右上角「刷新全部额度」实时检测（不会伪造或估算数值）。`;
    } else if (needsRenewAccounts > 0) {
      hint.classList.remove("hidden");
      hint.textContent = `当前有 ${needsRenewAccounts} 个账号待续期或需重新鉴权，可点击「当前账号」查看，或前往账号列表执行检测刷新。`;
    } else if (totalAccounts > 0 && limitedAccounts === totalAccounts) {
      hint.classList.remove("hidden");
      hint.textContent = "上游返回所有账号当前生图剩余额度均为 0（已限流）。请等待官方配额恢复或补充新账号。";
    } else {
      hint.classList.add("hidden");
      hint.textContent = "";
    }

    const ebBox = $("errorBreakdownBox");
    const eb = lastStatsData?.errorBreakdown;
    if (ebBox) {
      if (eb && Array.isArray(eb.byCode) && eb.byCode.length > 0) {
        ebBox.classList.remove("hidden");
        const rate = eb.totalCalls > 0 ? Math.round((eb.successCalls / eb.totalCalls) * 100) : 0;
        const avgText = typeof eb.avgDurationMs === "number" ? ` · 平均耗时 ${(eb.avgDurationMs / 1000).toFixed(1)}s` : "";
        $("errorBreakdownMeta").textContent = `最近 ${eb.totalCalls} 次尝试 · 成功率 ${rate}% · 失败 ${eb.failedCalls} 次${avgText}`;
        $("errorBreakdownPills").replaceChildren(...eb.byCode.map((item) => {
          const isWarn = ["rate_limited", "rate_limit_exceeded", "image_quota_exhausted", "http_429", "cancelled", "http_499"].includes(item.code);
          const fallback = describeFailureCode(item.code, item.status);
          const titleText = item.label || fallback.label;
          const detailText = item.detail || fallback.detail;
          const statusSuffix = item.status && !titleText.includes(String(item.status)) ? ` (${item.status})` : "";
          const pill = el("span", isWarn ? "error-pill warn" : "error-pill", `${titleText}${statusSuffix} × ${item.count}`);
          const rawRef = item.status && !String(item.code || "").includes(String(item.status))
            ? `${item.code} / HTTP ${item.status}`
            : (item.code || (item.status ? `HTTP ${item.status}` : ""));
          pill.title = `${titleText}${rawRef ? `（${rawRef}）` : ""}：${detailText}`;
          return pill;
        }));
      } else {
        ebBox.classList.add("hidden");
      }
    }

    const problematicCount = accounts.filter(isProblematicAccount).length;
    const visibleAccounts = filterAndSortStatsAccounts(accounts);
    syncStatsControls(accounts.length, visibleAccounts.length, problematicCount);

    const tbody = $("statsRows");
    if (!accounts.length) {
      const tr = el("tr");
      const td = el("td", "stats-empty", "号池暂无账号，暂无额度统计明细。");
      td.colSpan = 7;
      tr.append(td);
      tbody.replaceChildren(tr);
      return;
    }
    if (!visibleAccounts.length) {
      const tr = el("tr");
      const filterName = statsFilterLabels[statsFilter] || statsFilterLabels.available;
      const td = el("td", "stats-empty", `当前筛选「${filterName}」下暂无匹配账号，可点击上方「当前账号」查看全部。`);
      td.colSpan = 7;
      tr.append(td);
      tbody.replaceChildren(tr);
      return;
    }

    const rows = [];
    for (const account of visibleAccounts) {
      const tr = el("tr");
      const q = quotaBadgeInfo(account);
      const nameTd = el("td");
      nameTd.append(el("strong", "", account.slotLabel || account.email));
      if (account.priority) {
        nameTd.append(" ", el("span", "pill priority", "优先"));
      }
      const expBadge = formatExpiryBadge(account);
      if (expBadge) {
        const expEl = el("span", "pill " + expBadge.cls, expBadge.text);
        if (expBadge.title) expEl.title = expBadge.title;
        nameTd.append(" ", expEl);
      }
      tr.append(nameTd);

      const planTd = el("td");
      planTd.append(el("span", "pill " + (account.planType ? "plan" : "neutral"),
        account.planType ? account.planType.toUpperCase() : "未知"));
      tr.append(planTd);

      const statusTd = el("td");
      statusTd.append(el("span", "pill " + q.cls, q.statusLabel));
      tr.append(statusTd);

      const quotaTd = el("td", "quota-num", q.quotaCell);
      if (q.title) quotaTd.title = q.title;
      tr.append(quotaTd);

      const sCalls = account.successCalls || 0;
      const fCalls = account.failCalls || 0;
      const totalCalls = sCalls + fCalls;
      const effectiveRate = (account.recentCalls || 0) >= 5 && typeof account.recentSuccessRate === "number"
        ? account.recentSuccessRate
        : account.successRate;
      const rateSuffix = typeof effectiveRate === "number"
        ? ((account.recentCalls || 0) >= 5 ? ` (近${account.recentCalls}次 ${effectiveRate}%)` : ` (${effectiveRate}%)`)
        : "";
      const hasEnoughSamples = (account.recentCalls || 0) >= 5 || totalCalls >= 5;
      const rateClass = hasEnoughSamples && typeof effectiveRate === "number"
        ? (effectiveRate < 60 ? "fail-rate-high" : effectiveRate < 75 ? "fail-rate-mid" : "")
        : "";
      const callsTd = el("td", rateClass, `${sCalls} / ${fCalls}${rateSuffix}`);
      if (typeof account.successRate === "number" && (account.recentCalls || 0) >= 5) {
        callsTd.title = `近 ${account.recentCalls} 次成功率 ${account.recentSuccessRate}% · 累计成功率 ${account.successRate}%`;
      }
      tr.append(callsTd);

      const checkedText = account.quotaCheckedAt
        ? formatTime(account.quotaCheckedAt, "")
        : (account.quotaError ? "查询失败" : "尚未检测");
      const checkedTd = el("td", "muted", checkedText);
      if (account.quotaError) checkedTd.title = account.quotaError;
      tr.append(checkedTd);

      const actTd = el("td");
      const btn = el("button", "btn secondary small", "检测额度");
      btn.type = "button";
      btn.disabled = poolBusy;
      btn.addEventListener("click", async () => {
        btn.textContent = "检测中…";
        await refreshAccounts({
          id: account.id,
          quotaOnly: true,
          force: account.tokenState !== "unexpired_unverified",
        });
      });
      actTd.append(btn);
      tr.append(actTd);

      rows.push(tr);
    }
    tbody.replaceChildren(...rows);
  }
  let startWebOAuth;
  function syncBatchBar(visibleIds) {
    const validIds = new Set((lastPoolData?.accounts || []).map((a) => a.id));
    for (const id of [...selectedPoolIds]) {
      if (!validIds.has(id)) selectedPoolIds.delete(id);
    }
    const count = selectedPoolIds.size;
    if ($("poolSelectedCount")) $("poolSelectedCount").textContent = `已选 ${count} 个`;
    const allChecked = visibleIds.length > 0 && visibleIds.every((id) => selectedPoolIds.has(id));
    if ($("poolSelectAll")) $("poolSelectAll").checked = allChecked;
    const disableBatch = poolBusy || count === 0;
    for (const bid of ["batchRefreshBtn", "batchPriorityOnBtn", "batchPriorityOffBtn", "batchRemoveBtn"]) {
      if ($(bid)) $(bid).disabled = disableBatch;
    }
  }
  function renderPoolView(data) {
    lastPoolData = data || { total: 0, accounts: [] };
    $("poolCount").textContent = data.total;
    const summary = data.summary || { total: data.total, valid: 0, needsRenew: 0 };
    const qs = data.quotaStats || {};
    if (data.total) {
      const quotaSeg = qs.checked > 0
        ? ` · 生图可用 ${qs.active ?? 0} · 限流 ${qs.limited ?? 0} · 剩余额度 ${qs.totalQuota ?? 0}`
        : ` · 生图额度待检测`;
      const priorityCount = data.priorityCount ?? data.accounts.filter((a) => a.priority).length;
      const prioritySeg = priorityCount > 0
        ? ` · 优先号池 ${priorityCount}`
        : "";
      $("poolSummary").textContent =
        `共 ${summary.total} 个入池账号 · 有效 ${summary.valid} · 待续期/异常 ${summary.needsRenew}${prioritySeg}${quotaSeg}`;
    } else {
      $("poolSummary").textContent = "号池暂无账号 · 请先导入账号";
    }
    const list = $("poolList");
    list.replaceChildren();
    if (!data.accounts.length) {
      syncBatchBar([]);
      list.append(el("div", "empty", "独立号池暂无账号。请在「批量导入」进行网页登录授权或批量导入 TXT 账号。"));
      setPoolBusyState(poolBusy);
      return;
    }
    const visibleAccounts = data.accounts.filter((a) => matchesAccountQuery(a, poolSearch));
    const visibleIds = visibleAccounts.map((a) => a.id);
    syncBatchBar(visibleIds);
    if (!visibleAccounts.length) {
      list.append(el("div", "empty", `没有匹配「${poolSearch}」的账号，请清空搜索词查看全部。`));
      setPoolBusyState(poolBusy);
      return;
    }
    for (const account of visibleAccounts) {
      const item = el("div", "account-row" + (account.priority ? " is-priority" : ""));
      const left = el("div", "account-main");
      const head = el("div", "account-head");
      const selBox = document.createElement("input");
      selBox.type = "checkbox";
      selBox.className = "account-select";
      selBox.checked = selectedPoolIds.has(account.id);
      selBox.setAttribute("aria-label", "选中该账号");
      selBox.addEventListener("change", () => {
        if (selBox.checked) selectedPoolIds.add(account.id);
        else selectedPoolIds.delete(account.id);
        syncBatchBar(visibleIds);
      });
      head.append(selBox);
      head.append(el("strong", "", account.slotLabel || account.email));
      if (account.priority) {
        head.append(el("span", "pill priority", "优先"));
      }
      if (account.authType === "oauth") {
        head.append(el("span", "pill oauth", "网页授权"));
      }
      const badge = poolTokenBadges[account.tokenState] || (account.hasAccess
        ? poolTokenBadges.unexpired_unverified
        : poolTokenBadges.missing);
      head.append(el("span", "pill " + badge.cls, account.requiresAuthorization ? "重新授权" : badge.text));
      if (account.planType) {
        head.append(el("span", "pill plan", account.planType.toUpperCase()));
      }
      const expBadge = formatExpiryBadge(account);
      if (expBadge) {
        const expEl = el("span", "pill " + expBadge.cls, expBadge.text);
        if (expBadge.title) expEl.title = expBadge.title;
        head.append(expEl);
      }
      left.append(head);
      if (account.channels) {
        const labels = { codex: "Codex 对话", webText: "网页文本", webImage: "网页生图" };
        const statuses = { pending: "待验证", verified: "已验证", rejected: "已拒绝" };
        const details = el("details", "");
        details.append(el("summary", "", "模型权限与来源"));
        for (const [key, channel] of Object.entries(account.channels)) {
          const checked = channel.checkedAt ? formatTime(channel.checkedAt, "检测于 ") : "";
          details.append(el("div", "", [labels[key], statuses[channel.status], checked].filter(Boolean).join(" · ")));
          if (channel.trial?.length) details.append(el("div", "", `手动试用（可能消耗生图额度）：${channel.trial.join(", ")}`));
          if (channel.verified.length) details.append(el("small", "", channel.verified.join(", ")));
          for (const [ids, label] of [[channel.unverified, "客户端别名"], [channel.available, "可用目录"], [channel.requestable, "可申请目录"]]) {
            if (ids.length) details.append(el("div", "", `${label}（待验证）：${ids.join(", ")}`));
          }
        }
        details.append(el("small", "", "手动发送文本或生图请求可能消耗相应额度。"));
        left.append(details);
      }

      const q = quotaBadgeInfo(account);
      const usagePart = (account.successCalls || account.failCalls)
        ? `成功 ${account.successCalls || 0} / 失败 ${account.failCalls || 0}${typeof account.successRate === "number" ? `（成功率 ${account.successRate}%）` : ""}`
        : "";
      const resetPart = account.quotaResetAt ? formatTime(account.quotaResetAt, "预计恢复 ") : "";
      const checkedPart = account.quotaCheckedAt ? formatTime(account.quotaCheckedAt, "额度检测于 ") : "";
      const errPart = account.quotaError ? "额度错误：" + account.quotaError : "";
      const sub = [
        formatTime(account.updatedAt),
        checkedPart,
        resetPart,
        usagePart,
        errPart,
        rowMessages.get(account.id),
      ].filter(Boolean).join(" · ");
      left.append(el("small", "", sub || "已在 Providers 独立入驻 · 轮询与故障转移就绪 · Token 无明文显示"));
      item.append(left);

      const side = el("div", "account-side");
      const quotaPill = el("span", "quota-pill " + q.cls, q.pillText);
      if (q.title) quotaPill.title = q.title;
      side.append(quotaPill);

      const controls = el("div", "account-buttons");
      const priorityLabel = document.createElement("label");
      priorityLabel.className = "priority-switch";
      priorityLabel.title = "开启后该账号将加入优先号池，生图与对话请求会优先调度";
      const priorityInput = document.createElement("input");
      priorityInput.type = "checkbox";
      priorityInput.checked = account.priority === true;
      priorityInput.setAttribute("aria-label", "优先使用该账号");
      priorityInput.addEventListener("change", async () => {
        const nextPriority = priorityInput.checked;
        priorityLabel.classList.add("busy");
        priorityInput.disabled = true;
        try {
          await api("priority", { id: account.id, priority: nextPriority });
          await loadPool();
          notice(nextPriority ? "已开启优先使用，该账号已加入优先号池" : "已关闭优先使用，该账号已移出优先号池");
        } catch (err) {
          priorityInput.checked = !nextPriority;
          notice("更新优先状态失败：" + err.message, true);
        } finally {
          priorityLabel.classList.remove("busy");
          priorityInput.disabled = false;
        }
      });
      priorityLabel.append(
        priorityInput,
        el("span", "switch-track", ""),
        el("span", "switch-label", "优先使用"),
      );
      const refresh = el("button", "btn secondary small", account.state === "needs_renew" ? "网页授权" : "检测/刷新");
      refresh.type = "button";
      refresh.disabled = poolBusy;
      refresh.addEventListener("click", async () => {
        if (account.state === "needs_renew") {
          tab("import");
          $("oauthCard")?.scrollIntoView({ behavior: "smooth" });
          await startWebOAuth(account.id);
          return;
        }
        refresh.textContent = "处理中…";
        await refreshAccounts({ id: account.id, force: account.tokenState !== "unexpired_unverified" });
      });
      const remove = el("button", "btn secondary small", "移除");
      remove.type = "button";
      let confirming = false;
      remove.addEventListener("click", async () => {
        if (!confirming) {
          confirming = true;
          remove.classList.add("danger");
          remove.textContent = "确认移除";
          return;
        }
        remove.disabled = true;
        try {
          const removed = await api("remove", { id: account.id });
          rowMessages.delete(account.id);
          await loadPool();
          if (removed.connectionError)
            notice("账号已移除，但 Magpie 供应商状态同步失败", true);
          else if (removed.providerConnected === false)
            notice("最后一个账号已移除，GPT号池已自动断开");
          else
            notice("账号已从本地号池移除，其余账号将继续轮询工作");
        }
        catch (err) { notice(err.message, true); remove.disabled = false; }
      });
      controls.append(priorityLabel, refresh, remove);
      side.append(controls);
      item.append(side);
      list.append(item);
    }
    setPoolBusyState(poolBusy);
  }
  let poolSweepRefreshTimer = null;
  let statsAutoRefreshTimer = null;
  let lastPoolRefreshAt = 0;
  function scheduleSweepFollowup(sweepRunning) {
    if (poolSweepRefreshTimer) {
      clearTimeout(poolSweepRefreshTimer);
      poolSweepRefreshTimer = null;
    }
    if (sweepRunning && !poolBusy && !busy) {
      poolSweepRefreshTimer = setTimeout(() => {
        poolSweepRefreshTimer = null;
        void loadPool();
      }, 3000);
    }
  }
  function scheduleStatsAutoRefresh(data) {
    if (statsAutoRefreshTimer) {
      clearTimeout(statsAutoRefreshTimer);
      statsAutoRefreshTimer = null;
    }
    if (activeTab !== "stats" || poolBusy || busy) return;
    if (data?.sweepRunning) {
      statsAutoRefreshTimer = setTimeout(() => {
        statsAutoRefreshTimer = null;
        void loadStats();
      }, 3000);
      return;
    }
    const limitedList = (data?.accounts || []).filter((a) => accountQuotaStatus(a) === "limited");
    if (!limitedList.length) return;
    const now = Date.now();
    let delayMs = 20_000;
    for (const acc of limitedList) {
      const resetMs = Date.parse(acc.nextCheckAt);
      if (Number.isFinite(resetMs)) {
        const diff = resetMs <= now ? 10_000 : Math.min(20_000, Math.max(3_000, resetMs - now + 4_000));
        delayMs = Math.min(delayMs, diff);
      }
    }
    statsAutoRefreshTimer = setTimeout(() => {
      statsAutoRefreshTimer = null;
      void loadStats();
    }, delayMs);
  }
  async function loadPool() {
    lastPoolRefreshAt = Date.now();
    try {
      const data = await api("accounts");
      renderPoolView(data);
      renderStatsView(data);
      scheduleSweepFollowup(data.sweepRunning === true);
    } catch (err) {
      $("poolList").replaceChildren(el("p", "muted", "无法读取号池：" + err.message));
    }
  }
  let dailyRequest = 0, renderedDailyRange = null, selectedDailyDate = null;
  const dailyNumber = new Intl.NumberFormat("zh-CN");
  const dailyTime = new Intl.DateTimeFormat("zh-CN", {
    timeZone: "Asia/Shanghai", month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  });

  function dailyPoint(row) {
    if (row.success === null) return `${row.date} · 无历史记录`;
    return `${row.date} · 成功 ${dailyNumber.format(row.success)} 次，失败 ${dailyNumber.format(row.failed)} 次`;
  }
  function renderDailyStats(data, range) {
    const status = $("dailyStatus");
    status.textContent = "";
    hidden("dailyContent", !data.coverageFrom);
    if (!data.coverageFrom) {
      status.textContent = "暂无历史记录。这里会显示生图和改图的执行结果。";
      renderedDailyRange = null;
      return;
    }
    const first = Date.parse(data.coverageFrom);
    if (first > Date.parse(`${data.days[0].date}T00:00:00+08:00`)) {
      status.textContent = `现有记录从 ${dailyTime.format(first)} 起，较早日期显示为「—」。`;
    }
    $("dailySuccess").textContent = dailyNumber.format(data.totals.success);
    $("dailyFailed").textContent = dailyNumber.format(data.totals.failed);
    const peak = Math.max(1, ...data.days.map(row => Math.max(row.success, row.failed)));
    const magnitude = 10 ** Math.floor(Math.log10(Math.ceil(peak / 4)));
    const step = [1, 2, 5, 10].map(factor => factor * magnitude).find(tick => tick * 4 >= peak);
    const scale = 4 * step;
    $("dailyAxis").replaceChildren(...[4, 3, 2, 1, 0].map(tick => el("span", "", dailyNumber.format(tick * step))));
    const viewport = $("dailyViewport");
    const scroll = viewport.scrollLeft;
    const chart = $("dailyChart");
    const focus = chart.contains(document.activeElement) ? document.activeElement : null;
    if (!data.days.some(row => row.date === selectedDailyDate)) selectedDailyDate = data.days.at(-1).date;
    function select(button, row) {
      selectedDailyDate = row.date;
      for (const day of chart.children) day.setAttribute("aria-pressed", String(day === button));
      $("dailyPoint").textContent = dailyPoint(row);
    }
    const columns = data.days.map(row => {
      const button = el("button", "daily-day");
      button.type = "button";
      button.dataset.date = row.date;
      button.title = dailyPoint(row);
      button.setAttribute("aria-label", button.title);
      button.setAttribute("aria-pressed", "false");
      const bars = el("span", "daily-bars");
      bars.setAttribute("aria-hidden", "true");
      if (row.success === null) bars.append(el("span", "daily-missing", "—"));
      else for (const [className, count] of [["daily-success", row.success], ["daily-failed", row.failed]]) {
        const bar = el("span", className);
        bar.style.height = `${100 * count / scale}%`;
        bars.append(bar);
      }
      button.append(bars, el("span", "daily-date", row.date.slice(5).replace("-", "/")));
      button.addEventListener("click", () => select(button, row));
      button.addEventListener("focus", () => select(button, row));
      return button;
    });
    chart.replaceChildren(...columns);
    const chosen = data.days.findIndex(row => row.date === selectedDailyDate);
    select(columns[chosen], data.days[chosen]);
    viewport.scrollLeft = renderedDailyRange === range ? scroll : viewport.scrollWidth;
    if (focus) columns.find(node => node.dataset.date === focus.dataset.date)?.focus({ preventScroll: true });
    renderedDailyRange = range;
    $("dailyRows").replaceChildren(...data.days.map(row => {
      const tr = el("tr");
      const date = el("th", "", row.date);
      date.scope = "row";
      tr.append(date, ...[row.success, row.failed].map(count => el("td", "", count === null ? "—" : dailyNumber.format(count))));
      return tr;
    }));
  }
  async function loadDailyStats() {
    const range = $("dailyRange").value;
    const request = ++dailyRequest;
    if (range !== renderedDailyRange) {
      $("dailyStatus").textContent = "正在读取每日统计…";
      hidden("dailyContent", true);
    }
    try {
      const data = await api(`stats/daily?days=${range}`);
      if (request === dailyRequest) renderDailyStats(data, range);
    } catch (error) {
      if (request !== dailyRequest) return;
      renderedDailyRange = null;
      hidden("dailyContent", true);
      $("dailyStatus").textContent = "无法读取每日统计。" + error.message;
    }
  }
  async function loadStats() {
    void loadDailyStats();
    try {
      const data = await api("stats");
      renderStatsView(data);
      scheduleStatsAutoRefresh(data);
      renderPoolView({
        total: data.total,
        summary: {
          total: data.total,
          valid: (data.accounts || []).filter((a) => a.tokenState === "unexpired_unverified").length,
          needsRenew: (data.accounts || []).filter((a) => a.tokenState !== "unexpired_unverified").length,
        },
        quotaStats: data.quotaStats,
        accounts: data.accounts || [],
      });
    } catch (err) {
      $("statsMeta").textContent = "无法读取额度统计：" + err.message;
    }
  }
  const taskLabels = { chat: "聊天", image: "出图", edit: "改图", running: "处理中", queued: "排队中", complete: "完成", success: "成功", partial: "部分完成", failed: "失败", unknown: "结果待确认", cancelled: "已取消", blocked: "内容政策拒绝", stored: "已暂存", cleaned: "已清理", never: "未暂存", unreadable: "文件不可读", write_failed: "暂存失败" };
  function readFileBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("无法读取文件"));
      reader.onload = () => resolve(reader.result.slice(reader.result.indexOf(",") + 1));
      reader.readAsDataURL(file);
    });
  }
  function showCopyable(parent, text, label) {
    const field = el("textarea");
    field.readOnly = true; field.value = text; field.setAttribute("aria-label", label);
    parent.append(el("p", "muted", label), field);
    field.focus(); field.select();
  }
  function saveThroughMagpie(png, name) {
    const id = Array.from(crypto.getRandomValues(new Uint32Array(4))).join("-");
    return new Promise((resolve, reject) => {
      function finish(error) {
        clearTimeout(timer); window.removeEventListener("message", answer);
        if (error) reject(Error("宿主保存未完成")); else resolve();
      }
      function answer(event) {
        const m = event.data;
        if (event.source === parent && m?.magpie === 1 && m.id === id) finish(m.error);
      }
      const timer = setTimeout(() => finish(true), 8000);
      window.addEventListener("message", answer);
      parent.postMessage({ magpie: 1, id, method: "image.save", params: { png, name } }, "*");
    });
  }
  let closeTaskPreview;
  function previewTaskImage(row, blob) {
    closeTaskPreview?.();
    const box = el("div"), image = el("img"), url = URL.createObjectURL(blob);
    image.src = url;
    image.alt = "可另存的原图";
    image.style.maxWidth = "min(100%, 420px)"; image.style.maxHeight = "240px";
    box.append(image, el("p", "muted", "右键或长按原图以保存。预览保留 2 分钟。")); row.append(box);
    const timer = setTimeout(close, 120000);
    function close() {
      clearTimeout(timer); box.remove(); URL.revokeObjectURL(url); closeTaskPreview = undefined;
    }
    closeTaskPreview = close;
  }
  async function saveTaskImage(path, name, row) {
    const res = await fetch("api/" + path + "/file", { headers: { "X-GPTFree-Session": session }, cache: "no-store", credentials: "omit" });
    if (!res.ok) throw Error("本地文件不可用");
    const blob = await res.blob();
    if (window !== parent || self.origin === "null") {
      if (window !== parent && blob.type === "image/png" && blob.size <= 16 * 1024 ** 2) {
        try { await saveThroughMagpie(blob, name); notice("已交给 Magpie 保存"); return; } catch {}
      }
      previewTaskImage(row, blob);
      return;
    }
    const link = el("a"); link.href = URL.createObjectURL(blob); link.download = name + "." + blob.type.split("/")[1];
    document.body.append(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 60000);
  }
  function taskButton(parent, label, action) {
    const button = el("button", "", label);
    button.type = "button";
    button.onclick = async () => {
      button.disabled = true;
      try { await action(); } catch (err) { notice(err.message, true); }
      finally { button.disabled = false; }
    };
    parent.append(button);
  }
  function restoreForm(parent, path, task) {
    const prompt = el("textarea"), label = el("label", "", "原提示词");
    label.append(prompt); parent.append(label);
    const pickers = {};
    if (task.kind === "edit") for (const [field, title] of [["images", "原图片（按原顺序）"], ["masks", "原蒙版（如有，按原顺序）"]]) {
      const picker = el("input"), label = el("label", "", title);
      picker.type = "file"; picker.multiple = true; picker.accept = "image/*";
      label.append(picker); parent.append(label); pickers[field] = picker;
    }
    taskButton(parent, "核对原输入", async () => {
      const input = { prompt: prompt.value, images: [], masks: [] };
      let chars = 0;
      for (const picker of Object.values(pickers)) {
        if (picker.files.length > 8) throw Error("每组最多选择 8 个文件");
        for (const f of picker.files) {
          if (f.size > 10 * 1024 ** 2) throw Error("单个文件不能超过 10 MiB");
          chars += 4 * Math.ceil(f.size / 3);
        }
      }
      if (chars > 32 * 1024 ** 2) throw Error("输入超过 32 MiB 请求限制");
      for (const [field, picker] of Object.entries(pickers)) for (const f of picker.files) {
        input[field].push({ filename: f.name, mime_type: f.type, b64: await readFileBase64(f) });
      }
      await api(path + "/inputs", { revision: task.revision, input }); await loadTasks();
    });
  }
  async function loadTasks() {
    const host = $("taskRows");
    try {
      const { tasks, aggregate: a } = await api("tasks");
      const rate = (count, total) => total ? `${(100 * count / total).toFixed(1)}%（${count}/${total}）` : "暂无样本";
      $("taskAggregate").textContent = `近 ${a.windowDays} 天图片任务 ${a.samples} 个（另有 ${a.cancelled} 个已取消）· 完整交付率 ${rate(a.complete, a.samples)} · 图片交付率 ${rate(a.delivered, a.images)} · 结果待确认：有回执 ${a.withReceipt} 项，无回执 ${a.withoutReceipt} 项 · 已找回 ${a.recovered} 项 · 排队 P95 ${a.queueP95Ms == null ? "暂无样本" : `${a.queueP95Ms} ms（${a.queueSamples} 项）`}`;
      closeTaskPreview?.();
      host.replaceChildren();
      if (!tasks.length) host.textContent = "暂无任务";
      for (const t of tasks) {
        const row = el("details"), route = "tasks/" + t.id;
        row.append(el("summary", "", `${new Date(t.started).toLocaleString()} · ${taskLabels[t.kind]} · ${taskLabels[t.status]} ${t.completed}/${t.requested} · ${(t.elapsedMs / 1000).toFixed(1)} 秒`));
        if (t.reason) row.append(el("p", "", t.reason));
        for (const i of t.items) {
          const line = el("div"), path = route + "/items/" + i.index;
          const parts = [`第 ${i.index + 1} 项`, taskLabels[i.state], taskLabels[i.storage], i.reason];
          if (i.recovered) parts.push("已从原对话找回");
          const info = i.inspection;
          if (info) parts.push(`实际尺寸 ${info.width ?? "?"} × ${info.height ?? "?"}`, info.actualFormat?.toUpperCase() || "格式未验证",
            info.hasTransparentPixels == null ? "透明像素未验证" : info.hasTransparentPixels ? "有透明像素" : "无透明像素",
            info.frameCount == null ? "帧数未验证" : `${info.frameCount} 帧`, ...info.warnings);
          for (const [k, label] of [["queueMs", "排队"], ["upstreamMs", "等待上游"], ["downloadMs", "取回"]]) {
            if (i[k] != null) parts.push(`${label} ${i[k]} ms`);
          }
          line.append(el("p", "", parts.filter(Boolean).join(" · ")));
          const download = () => saveTaskImage(path, t.id + "-" + (i.index + 1), line);
          if (i.download) taskButton(line, "下载", download);
          else if (i.recover) taskButton(line, "查找原结果", async () => {
            const result = await api(path + "/recover", { revision: t.revision });
            if (result.file) return download();
            showCopyable(line, result.url, "在原授权账号的浏览器中打开此对话");
            if (i.canAttach && !line.querySelector(".recovered-file")) {
              const picker = el("input", "recovered-file");
              picker.type = "file"; picker.accept = "image/png,image/jpeg,image/gif,image/webp";
              const label = el("label", "", "选择从原对话下载的图片");
              label.append(picker); line.append(label);
              taskButton(line, "保存到本任务", async () => {
                const file = picker.files[0];
                if (!file || file.size === 0 || file.size > 16 * 1024 ** 2) throw new Error("请选择一张 16 MiB 以内的图片");
                await api(path + "/recovered-file", { revision: t.revision, b64: await readFileBase64(file) });
                await loadTasks();
              });
            }
          });
          if (i.retry) taskButton(line, "补做这一张", async () => { await api(path + "/retry", { revision: t.revision }); await loadTasks(); });
          if (i.needsInput) restoreForm(line, path, t);
          row.append(line);
        }
        if (t.canClean) {
          let confirmed = false;
          const clean = el("button", "", "清理任务内容"); clean.type = "button";
          clean.onclick = async () => {
            if (!confirmed) { confirmed = true; clean.textContent = "确认清除图片、回执和补做输入"; return; }
            clean.disabled = true;
            try { await api(route + "/cleanup", { revision: t.revision }); await loadTasks(); }
            catch (err) { notice(err.message, true); clean.disabled = false; }
          };
          row.append(clean);
        }
        taskButton(row, "复制脱敏诊断", async () => {
          const text = JSON.stringify(await api(route + "/export"), null, 2);
          try { await navigator.clipboard.writeText(text); notice("诊断已复制"); }
          catch { showCopyable(row, text, "选中后复制脱敏诊断"); }
        });
        host.append(row);
      }
    } catch (err) { host.textContent = err.message; }
  }
  function tab(next) {
    activeTab = next;
    document.querySelectorAll(".tab").forEach((button) => {
      const selected = button.dataset.tab === next;
      button.classList.toggle("active", selected);
      button.setAttribute("aria-selected", selected ? "true" : "false");
    });
    hidden("importPanel", next !== "import");
    hidden("poolPanel", next !== "pool");
    hidden("tasksPanel", next !== "tasks");
    if (next === "tasks") loadTasks();
    hidden("statsPanel", next !== "stats");
    hidden("policyPanel", next !== "policy");
    if (next === "pool") loadPool();
    if (next === "stats") loadStats();
    if (next === "policy") { loadPolicy(); loadLogs(); }
  }

  // --- rotation strategy + scheduled sweep -------------------------------
  let policyState = null;

  function renderStrategyCards(strategies, selected) {
    const host = $("strategyCards");
    host.replaceChildren(...strategies.map((strategy) => {
      const card = el("button", "strategy-card");
      card.type = "button";
      card.dataset.strategy = strategy.id;
      card.setAttribute("role", "radio");
      const isOn = strategy.id === selected;
      card.classList.toggle("selected", isOn);
      card.setAttribute("aria-checked", isOn ? "true" : "false");
      const title = el("div", "strategy-name");
      title.append(el("span", "tick", "✓"), el("span", "", strategy.name));
      card.append(title, el("div", "strategy-detail", strategy.detail));
      card.addEventListener("click", () => {
        host.querySelectorAll(".strategy-card").forEach((node) => {
          const on = node === card;
          node.classList.toggle("selected", on);
          node.setAttribute("aria-checked", on ? "true" : "false");
        });
        if (policyState) policyState.settings.rotation.strategy = strategy.id;
        setPolicyDirty(true);
      });
      return card;
    }));
  }

  function sweepHintText(settings, sweep) {
    const parts = [];
    parts.push(sweep?.running ? "巡检正在运行…" : "巡检空闲");
    if (!settings.sweep.enabled) parts.push("已关闭定时巡检");
    else if (settings.sweep.intervalMinutes === 0) parts.push("只在插件启动时跑一次");
    else parts.push(`每 ${settings.sweep.intervalMinutes} 分钟检查一次`);
    const scheduler = sweep?.scheduler;
    if (scheduler) {
      const lag = Math.max(scheduler.oldestSweepWaitMs, scheduler.maxSweepWaitMs);
      const capSeg = scheduler.totalCapacity
        ? `进程 ${scheduler.liveCount}/${scheduler.maxWorkers} · 槽位 ${scheduler.inFlightCount ?? 0}/${scheduler.totalCapacity} · 排队 ${scheduler.waitingCount}`
        : `进程 ${scheduler.liveCount}/${scheduler.maxWorkers}，排队 ${scheduler.waitingCount}`;
      parts.push(capSeg);
      parts.push(`巡检最长等待 ${Math.ceil(lag / 1000)} 秒，上次观测 ${new Date(scheduler.observedAtMs).toLocaleTimeString()}`);
    }
    parts.push(`跳过 ${settings.sweep.staleAfterMinutes} 分钟内已检测过的账号`);
    if (settings.sweep.autoRenewEnabled) {
      parts.push(`临期自动续签：提前 ${settings.sweep.renewBeforeHours ?? 24} 小时，每轮最多 ${settings.sweep.maxRenewPerSweep ?? 5} 个`);
    } else {
      parts.push("已关闭临期自动续签");
    }
    return parts.join(" · ");
  }

  function setPolicyDirty(dirty) {
    policyDirty = Boolean(dirty);
    const btn = $("savePolicy");
    if (!btn) return;
    btn.classList.toggle("is-dirty", policyDirty);
    if (!btn.disabled) btn.textContent = policyDirty ? "保存策略 *" : "保存策略";
  }

  function applyPolicyToForm(data) {
    policyState = data;
    setPolicyDirty(false);
    const settings = data.settings;
    renderStrategyCards(data.strategies || [], settings.rotation.strategy);
    $("skipRateLimited").checked = settings.rotation.skipRateLimited;
    $("respectPreferredSlot").checked = settings.rotation.respectPreferredSlot;
    $("sweepEnabled").checked = settings.sweep.enabled;
    $("sweepPauseDuringImport").checked = settings.sweep.pauseDuringImport;
    if ($("sweepAutoRenew")) $("sweepAutoRenew").checked = settings.sweep.autoRenewEnabled !== false;
    $("sweepInterval").value = String(settings.sweep.intervalMinutes);
    $("sweepStale").value = String(settings.sweep.staleAfterMinutes);
    if ($("sweepRenewBeforeHours")) $("sweepRenewBeforeHours").value = String(settings.sweep.renewBeforeHours ?? 24);
    if ($("sweepMaxRenewPerSweep")) $("sweepMaxRenewPerSweep").value = String(settings.sweep.maxRenewPerSweep ?? 5);
    const proxyCfg = settings.proxy || { defaultProxy: "", proxyPool: [], stickyBySlot: true };
    if ($("proxyDefault")) $("proxyDefault").value = proxyCfg.defaultProxy || "";
    if ($("proxyPool")) $("proxyPool").value = Array.isArray(proxyCfg.proxyPool) ? proxyCfg.proxyPool.join("\n") : "";
    if ($("proxyStickyBySlot")) $("proxyStickyBySlot").checked = proxyCfg.stickyBySlot !== false;
    if ($("proxyHint")) {
      const poolLen = Array.isArray(proxyCfg.proxyPool) ? proxyCfg.proxyPool.length : 0;
      const encTag = (proxyCfg.encrypted || proxyCfg.hasAuthProxy) ? "（含认证/SOCKS5，已 AES-256-GCM 加密存储）" : "";
      $("proxyHint").textContent = poolLen > 0
        ? `当前生效：代理池共 ${poolLen} 个出口（${proxyCfg.stickyBySlot !== false ? "按账号固定绑定出口 IP" : "轮询分流"}）${encTag}。`
        : proxyCfg.defaultProxy
          ? `当前生效：全局默认代理 ${proxyCfg.defaultProxy}${encTag}。`
          : "当前未配置持久化代理，生图与巡检默认直连。";
    }
    const alertsCfg = settings.alerts || { enabled: false, webhookUrl: "", minActiveAccounts: 20, minTotalQuota: 200, alertOnDeactivated: true, cooldownMinutes: 60 };
    if ($("alertsEnabled")) $("alertsEnabled").checked = alertsCfg.enabled === true;
    if ($("alertsOnDeactivated")) $("alertsOnDeactivated").checked = alertsCfg.alertOnDeactivated !== false;
    if ($("alertsWebhookUrl")) $("alertsWebhookUrl").value = alertsCfg.webhookUrl || "";
    if ($("alertsMinActive")) $("alertsMinActive").value = String(alertsCfg.minActiveAccounts ?? 20);
    if ($("alertsMinQuota")) $("alertsMinQuota").value = String(alertsCfg.minTotalQuota ?? 200);
    if ($("alertsCooldownMinutes")) $("alertsCooldownMinutes").value = String(alertsCfg.cooldownMinutes ?? 60);
    if ($("alertsHint")) {
      $("alertsHint").textContent = alertsCfg.enabled && alertsCfg.webhookUrl
        ? `告警已开启：可用 < ${alertsCfg.minActiveAccounts} 或 额度 < ${alertsCfg.minTotalQuota}${alertsCfg.alertOnDeactivated !== false ? " 或发现封禁号" : ""} 时触发（冷却 ${alertsCfg.cooldownMinutes} 分钟）。`
        : alertsCfg.webhookUrl
          ? "已填写 Webhook，但尚未勾选「启用低水位与异常自动告警」。"
          : "未配置告警 Webhook，巡检不会主动外发通知。";
    }
    $("sweepHint").textContent = sweepHintText(settings, data.sweep);
    const strategy = (data.strategies || []).find((s) => s.id === settings.rotation.strategy);
    $("policyHint").textContent = strategy
      ? `当前生效：${strategy.name}。${settings.rotation.skipRateLimited ? "限流账号自动排到队尾。" : "注意：已关闭跳过限流账号，耗尽额度的账号仍可能被尝试。"}`
      : "";
  }

  async function loadPolicy() {
    try {
      applyPolicyToForm(await api("settings"));
    } catch (err) {
      $("policyHint").textContent = "无法读取策略设置：" + err.message;
    }
  }

  async function savePolicy() {
    if (!policyState) return;
    const proxyPoolLines = ($("proxyPool")?.value || "")
      .split(/[\r\n]+/)
      .map((line) => line.trim())
      .filter(Boolean);
    const next = {
      rotation: {
        strategy: policyState.settings.rotation.strategy,
        skipRateLimited: $("skipRateLimited").checked,
        respectPreferredSlot: $("respectPreferredSlot").checked,
      },
      sweep: {
        enabled: $("sweepEnabled").checked,
        pauseDuringImport: $("sweepPauseDuringImport").checked,
        autoRenewEnabled: $("sweepAutoRenew") ? $("sweepAutoRenew").checked : true,
        intervalMinutes: Number($("sweepInterval").value),
        staleAfterMinutes: Number($("sweepStale").value),
        renewBeforeHours: $("sweepRenewBeforeHours") ? Number($("sweepRenewBeforeHours").value) : 24,
        maxRenewPerSweep: $("sweepMaxRenewPerSweep") ? Number($("sweepMaxRenewPerSweep").value) : 5,
      },
      proxy: {
        defaultProxy: ($("proxyDefault")?.value || "").trim(),
        proxyPool: proxyPoolLines,
        stickyBySlot: $("proxyStickyBySlot") ? $("proxyStickyBySlot").checked : true,
      },
      alerts: {
        enabled: $("alertsEnabled") ? $("alertsEnabled").checked : false,
        webhookUrl: ($("alertsWebhookUrl")?.value || "").trim(),
        minActiveAccounts: $("alertsMinActive") ? Number($("alertsMinActive").value) : 20,
        minTotalQuota: $("alertsMinQuota") ? Number($("alertsMinQuota").value) : 200,
        alertOnDeactivated: $("alertsOnDeactivated") ? $("alertsOnDeactivated").checked : true,
        cooldownMinutes: $("alertsCooldownMinutes") ? Number($("alertsCooldownMinutes").value) : 60,
      },
    };
    try {
      setPolicyBusy(true);
      const saved = await api("settings", next);
      applyPolicyToForm(saved);
      notice("策略、自动续签、代理与告警设置已保存，下一次请求立即生效。");
    } catch (err) {
      notice("保存失败：" + err.message, true);
    } finally {
      setPolicyBusy(false);
    }
  }

  function setPolicyBusy(next) {
    $("savePolicy").disabled = next;
    $("runSweep").disabled = next;
    if ($("testAlertBtn")) $("testAlertBtn").disabled = next;
    if ($("testProxyBtn")) $("testProxyBtn").disabled = next;
    $("savePolicy").textContent = next ? "保存中…" : (policyDirty ? "保存策略 *" : "保存策略");
  }

  async function testProxyConnectivity() {
    const defaultProxy = ($("proxyDefault")?.value || "").trim();
    const proxyPool = ($("proxyPool")?.value || "")
      .split(/[\r\n]+/)
      .map((line) => line.trim())
      .filter(Boolean);
    if (!defaultProxy && !proxyPool.length) {
      notice("请先填写至少一个默认代理或代理池地址", true);
      return;
    }
    const host = $("proxyTestResults");
    try {
      setPolicyBusy(true);
      if (host) {
        host.classList.remove("hidden");
        host.replaceChildren(el("span", "muted tiny", "正在并发检测代理到 chatgpt.com 的连通性与延迟…"));
      }
      const res = await api("proxy/test", { defaultProxy, proxyPool });
      const items = Array.isArray(res.results) ? res.results : [];
      if (host) {
        host.replaceChildren(...items.map((item) => {
          const label = item.ok
            ? `✓ ${item.proxy} · HTTP ${item.status} · ${item.latencyMs}ms`
            : `✕ ${item.proxy} · ${item.error || "不可达"} (${item.latencyMs}ms)`;
          return el("span", "proxy-test-pill " + (item.ok ? "ok" : "fail"), label);
        }));
      }
      const okCount = items.filter((x) => x.ok).length;
      notice(`代理测速完成：${okCount} / ${items.length} 个出口可达`);
    } catch (err) {
      if (host) host.classList.add("hidden");
      notice("代理检测失败：" + err.message, true);
    } finally {
      setPolicyBusy(false);
    }
  }

  async function testWebhookAlert() {
    const webhookUrl = ($("alertsWebhookUrl")?.value || "").trim();
    if (!webhookUrl) {
      notice("请先填写告警 Webhook 地址", true);
      return;
    }
    try {
      setPolicyBusy(true);
      const res = await api("alerts/test", { webhookUrl });
      notice(`测试告警发送成功（HTTP ${res.status || 200}），请到群机器人/通道查收`);
    } catch (err) {
      notice("测试告警发送失败：" + err.message, true);
    } finally {
      setPolicyBusy(false);
    }
  }

  async function runSweepNow() {
    try {
      setPolicyBusy(true);
      $("sweepHint").textContent = "正在巡检全部账号额度…";
      const summary = await api("sweep/run", {});
      await loadPolicy();
      await loadLogs();
      notice(summary.aborted
        ? "巡检已中止（批量导入进行中或服务已停止）。"
        : `巡检完成：检查 ${summary.checked} 个，正常 ${summary.ok || 0}，` +
          `限流 ${summary.rateLimited || 0}，失败 ${summary.failed || 0}，跳过 ${summary.skipped || 0}。`);
    } catch (err) {
      notice("巡检失败：" + err.message, true);
      $("sweepHint").textContent = "";
    } finally {
      setPolicyBusy(false);
    }
  }

  // --- event log ---------------------------------------------------------
  function formatEventTime(iso) {
    const ms = Date.parse(iso);
    if (!Number.isFinite(ms)) return "--:--:--";
    const d = new Date(ms);
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:` +
      `${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  const FAILURE_CODE_LABELS = {
    timeout: { label: "等待出图超时", detail: "上游排队或生成耗时超过等待上限，属上游偶发拥堵，可自动切号重试" },
    worker_timeout: { label: "生图进程等待超时", detail: "本地 Worker 在超时窗口内未收到完成结果，属上游响应过慢" },
    stream_timeout: { label: "响应流卡死超时", detail: "SSE 长连接中途无进展触发硬超时断开，号池会自动释放槽位" },
    http_504: { label: "上游网关超时", detail: "OpenAI 或代理链路在规定时间内未返回响应" },
    upstream_504: { label: "上游网关超时", detail: "OpenAI 或代理链路在规定时间内未返回响应" },
    http_502: { label: "上游网关异常", detail: "OpenAI 返回 502 或代理网络瞬断，属临时网络/上游抖动" },
    upstream_502: { label: "上游网关异常", detail: "OpenAI 返回 502 或代理网络瞬断，属临时网络/上游抖动" },
    http_503: { label: "上游服务暂不可用", detail: "上游服务过载或临时维护，稍后自动恢复" },
    upstream_503: { label: "上游服务暂不可用", detail: "上游服务过载或临时维护，稍后自动恢复" },
    upstream_unavailable: { label: "上游连接中断", detail: "上游服务无响应或网络异常断开，属临时波动" },
    http_500: { label: "上游内部错误", detail: "OpenAI 服务端返回 500 内部异常，属上游偶发故障" },
    upstream_error: { label: "上游返回异常", detail: "OpenAI 接口返回异常状态，属上游临时故障" },
    upstream_http_error: { label: "上游接口异常", detail: "OpenAI 接口返回非预期 HTTP 错误" },
    http_400: { label: "请求被上游拒绝", detail: "提示词、参考图或参数不被上游接受，切号通常无效，请检查请求内容" },
    upstream_bad_request: { label: "请求参数被上游拒绝", detail: "提示词、参考图或参数格式不被上游接受，请检查请求内容" },
    content_policy_violation: { label: "触发内容安全限制", detail: "提示词或输入图命中 OpenAI 内容审核策略，请修改提示词后重试" },
    upstream_text_reply: { label: "上游仅回复文字未出图", detail: "ChatGPT 只返回文本说明而未生成图片，常见于提示词被委婉拒画" },
    rate_limited: { label: "触发频率限流", detail: "账号短时间请求过频被限流，号池会自动冷却并切号" },
    rate_limit_exceeded: { label: "触发频率限流", detail: "账号短时间请求过频被限流，号池会自动冷却并切号" },
    http_429: { label: "触发频率限流", detail: "账号短时间请求过频被限流，号池会自动冷却并切号" },
    image_quota_exhausted: { label: "账号生图额度用尽", detail: "该账号当前周期生图配额归零，号池会自动冷却并在恢复后启用" },
    unauthorized: { label: "账号授权已失效", detail: "登录态过期或被撤销，需自动续签或重新授权" },
    authorization_required: { label: "账号需要重新授权", detail: "登录凭据失效且未能自动续签，需重新登录授权" },
    invalid_token: { label: "访问令牌无效", detail: "Token 校验未通过或已吊销，需续签刷新" },
    http_401: { label: "账号授权已失效", detail: "登录态过期或被撤销，需自动续签或重新授权" },
    account_deactivated: { label: "账号已被官方停用", detail: "OpenAI 已封禁或停用该账号，号池已自动隔离" },
    forbidden: { label: "上游拒绝访问", detail: "请求被上游或风控策略拦截，可能与出口代理 IP 信誉有关" },
    http_403: { label: "上游拒绝访问", detail: "请求被上游或风控策略拦截，可能与出口代理 IP 信誉有关" },
    cloudflare_challenge: { label: "触发 Cloudflare 验证", detail: "当前出口 IP 命中人机质询，建议更换干净代理节点" },
    arkose_required: { label: "触发人机风控验证", detail: "上游要求额外 Arkose 验证，建议切换代理或等待冷却" },
    proxy_error: { label: "代理连接失败", detail: "代理节点无法连通或超时，连续失败将自动触发代理熔断" },
    network_error: { label: "网络连接失败", detail: "访问上游时网络异常中断，请检查出口网络或代理状态" },
    estuary_download_failed: { label: "成品图下载中断", detail: "图片已生成但从上游下载图片数据时连接断开" },
    worker_start_failed: { label: "本地进程启动失败", detail: "本地 Python Worker 启动异常，请检查运行环境" },
    worker_crashed: { label: "本地进程异常退出", detail: "本地 Python Worker 中途崩溃重启，系统会自动重建" },
    worker_error: { label: "本地进程执行异常", detail: "本地 Worker 处理请求时发生未预期异常" },
    invalid_worker_output: { label: "进程返回格式异常", detail: "本地 Worker 返回数据不完整或无法解析" },
    dependencies_missing: { label: "缺少 Python 依赖", detail: "本地 Python 环境缺少必要依赖包" },
    model_not_found: { label: "模型不可用", detail: "当前账号不支持所请求的模型或模型已下线" },
    http_404: { label: "接口或模型不存在", detail: "上游返回 404，所请求模型或资源不可用" },
    cancelled: { label: "请求已取消", detail: "调用方在生成完成前主动中断了请求" },
    http_499: { label: "请求已取消", detail: "调用方在生成完成前主动中断了请求" },
    http_507: { label: "本地任务记录写入失败", detail: "写入本地任务状态时出错，请检查磁盘空间与目录权限" },
    result_unknown: { label: "结果状态待确认", detail: "请求已提交但等待返回期间中断，实际可能已扣减额度" },
  };

  function describeFailureCode(code, status) {
    const key = String(code || "").trim().toLowerCase();
    if (FAILURE_CODE_LABELS[key]) return FAILURE_CODE_LABELS[key];
    const m = key.match(/^http_(\d{3})$/);
    const num = m ? Number(m[1]) : (typeof status === "number" ? status : null);
    if (num && FAILURE_CODE_LABELS[`http_${num}`]) return FAILURE_CODE_LABELS[`http_${num}`];
    if (num) return { label: `上游返回 HTTP ${num}`, detail: `上游接口返回 HTTP ${num} 错误` };
    return { label: code || "其他未知原因", detail: "未归类的失败事件，可在「运行日志」中查看时间线明细" };
  }

  function describeEvent(event) {
    if (event.event === "quota_sweep" || event.event === "quota_sweep_done") {
      const bits = [];
      if (event.event === "quota_sweep_done") {
        bits.push(`巡检结束`);
        if (event.checked !== undefined) bits.push(`检查 ${event.checked}`);
        if (event.ok !== undefined) bits.push(`正常 ${event.ok}`);
        if (event.renewed) bits.push(`续签 ${event.renewed}`);
        if (event.rateLimited !== undefined) bits.push(`限流 ${event.rateLimited}`);
        if (event.failed !== undefined) bits.push(`失败 ${event.failed}`);
        if (event.deactivated) bits.push(`封禁 ${event.deactivated}`);
        if (event.skipped !== undefined) bits.push(`跳过 ${event.skipped}`);
      } else {
        bits.push(event.renewed ? "巡检自动续签成功" : "巡检单个账号失败");
        if (event.code) bits.push(describeFailureCode(event.code, event.status).label);
        if (event.reason) bits.push(event.reason);
      }
      return { level: event.ok === false ? "fail" : "ok", text: bits.join(" · ") };
    }
    const bits = [];
    if (event.ok === true) bits.push("成功");
    else if (event.rateLimited === true) bits.push("额度耗尽");
    else if (event.status) bits.push("失败");
    else bits.push(event.ok === false ? "失败" : "—");
    if (event.status) bits.push(`HTTP ${event.status}`);
    if (event.retryAfter) {
      const minutes = Math.round(Number(event.retryAfter) / 60);
      bits.push(`冷却 ${minutes >= 60 ? Math.round(minutes / 60) + " 小时" : minutes + " 分钟"}`);
    }
    if (event.code) bits.push(describeFailureCode(event.code, event.status).label);
    if (typeof event.durationMs === "number") bits.push(`${(event.durationMs / 1000).toFixed(1)}s`);
    if (event.tried !== undefined) bits.push(`候选 ${event.tried} 个`);
    const level = event.ok === true ? "ok" : (event.rateLimited === true ? "warn" : "fail");
    return { level, text: bits.join(" · ") };
  }

  function renderLogs(events) {
    lastLogEvents = Array.isArray(events) ? events : [];
    const host = $("logView");
    const onlyFailures = $("logOnlyFailures").checked;
    const query = logSearch.trim().toLowerCase();
    const rows = lastLogEvents.filter((event) => {
      if (onlyFailures && !(event.ok === false || event.rateLimited === true || event.event === "quota_sweep")) return false;
      if (!query) return true;
      const codeLabel = event.code ? describeFailureCode(event.code, event.status).label : "";
      const hay = [event.event, event.slot, event.code, codeLabel, event.status, event.reason].filter(Boolean).join(" ").toLowerCase();
      return hay.includes(query);
    });
    if (!rows.length) {
      host.replaceChildren(el("div", "log-empty",
        query ? `没有匹配「${query}」的日志记录。` :
        onlyFailures ? "没有失败记录 —— 账号一直都能正常出图。" : "还没有日志；发生一次生图、对话或巡检后就会出现。"));
      return;
    }
    host.replaceChildren(...rows.slice().reverse().map((event) => {
      const info = describeEvent(event);
      const row = el("div", "log-row");
      const slot = event.slot ? ` ${event.slot}` : "";
      const kindLabel = event.event === "image_call" ? "生图" : event.event === "text_call" ? "对话" : "巡检";
      row.append(
        el("span", "log-time", formatEventTime(event.t)),
        el("span", "log-slot", kindLabel + slot),
        el("span", "log-" + info.level, info.text),
      );
      return row;
    }));
  }

  async function loadLogs() {
    try {
      const limit = $("logLimit").value || "100";
      const data = await api("logs?limit=" + encodeURIComponent(limit));
      renderLogs(data.events);
    } catch (err) {
      $("logView").replaceChildren(el("div", "log-empty", "无法读取日志：" + err.message));
    }
  }

  function setup() {
    // Always shown INSIDE Magpie's plugin frame. Choosing a file loads its
    // contents directly into #pasteAccounts so errors can be edited in place.
    $("refreshTasks").addEventListener("click", loadTasks);
    document.querySelectorAll(".tab").forEach((button) =>
      button.addEventListener("click", () => tab(button.dataset.tab)));
    $("goImport").addEventListener("click", () => {
      tab("import");
      $("pasteAccounts").focus();
    });
    $("checkPaste").addEventListener("click", async () => {
      if (busy) return;
      await previewText($("pasteAccounts").value, "文本框内容");
    });
    $("clearPaste").addEventListener("click", () => {
      if (busy) return;
      $("pasteAccounts").value = "";
      preview = null;
      previewSource = "";
      jobStates.clear();
      hidden("previewBox", true);
      $("fileName").textContent = "文件内容会直接填入下方文本框；若某行格式不对可直接改好后再导入";
      updateLineCounter();
      setBusy(false);
      notice("已清空输入框");
    });
    $("pasteAccounts").addEventListener("input", () => {
      if (!$("pasteAccounts").value.trim()) {
        preview = null;
        previewSource = "";
        hidden("previewBox", true);
      }
      updateLineCounter();
      setBusy(busy);
    });
    $("skipInvalid").addEventListener("change", () => setBusy(busy));
    $("proxyInput").addEventListener("input", () => {
      const val = $("proxyInput").value;
      $("poolProxyInput").value = val;
      if ($("statsProxyInput")) $("statsProxyInput").value = val;
    });
    $("poolProxyInput").addEventListener("input", () => {
      const val = $("poolProxyInput").value;
      $("proxyInput").value = val;
      if ($("statsProxyInput")) $("statsProxyInput").value = val;
    });
    $("statsProxyInput")?.addEventListener("input", () => {
      const val = $("statsProxyInput").value;
      $("proxyInput").value = val;
      $("poolProxyInput").value = val;
    });
    $("selectFile").addEventListener("click", (event) => {
      event.stopPropagation(); $("fileInput").click();
    });
    $("dropzone").addEventListener("click", (event) => {
      if (!busy && event.target !== $("selectFile")) $("fileInput").click();
    });
    $("dropzone").addEventListener("keydown", (event) => {
      if (!busy && ["Enter", " "].includes(event.key)) { event.preventDefault(); $("fileInput").click(); }
    });
    $("fileInput").addEventListener("change", (event) => {
      loadText(event.target.files?.[0]);
      event.target.value = "";
    });
    $("dropzone").addEventListener("dragover", (event) => {
      event.preventDefault(); $("dropzone").classList.add("dragging");
    });
    $("dropzone").addEventListener("dragleave", () => $("dropzone").classList.remove("dragging"));
    $("dropzone").addEventListener("drop", (event) => {
      event.preventDefault(); $("dropzone").classList.remove("dragging");
      loadText(event.dataTransfer?.files?.[0]);
    });
    $("consent").addEventListener("change", () => setBusy(busy));
    $("startButton").addEventListener("click", begin);
    $("cancelButton").addEventListener("click", cancel);
    $("againButton").addEventListener("click", () => {
      stopPolling(); preview = null; previewSource = ""; jobStates.clear();
      hidden("previewBox", true); hidden("progressBox", true);
      $("fileName").textContent = "文件内容会直接填入下方文本框；若某行格式不对可直接改好后再导入";
      $("pasteAccounts").value = "";
      updateLineCounter();
      $("cancelButton").textContent = "停止导入"; $("cancelButton").disabled = false;
      setBusy(false);
      $("pasteAccounts").focus();
      notice("文本框已清空，可以继续批量追加下一批账号到同一个号池");
    });
    $("refreshAccounts").addEventListener("click", loadPool);
    $("refreshAllPool").addEventListener("click", () => refreshAccounts({ all: true }));
    $("cleanupInvalidPool")?.addEventListener("click", cleanupInvalidAccounts);
    $("cleanupInvalidStats")?.addEventListener("click", cleanupInvalidAccounts);
    let confirmResetStats = false;
    let confirmResetTimer = null;
    $("resetStatsBtn")?.addEventListener("click", async () => {
      const btn = $("resetStatsBtn");
      if (!btn || poolBusy || busy) return;
      if (!confirmResetStats) {
        confirmResetStats = true;
        btn.classList.add("danger");
        btn.textContent = "确认清零统计";
        clearTimeout(confirmResetTimer);
        confirmResetTimer = setTimeout(() => {
          confirmResetStats = false;
          btn.classList.remove("danger");
          btn.textContent = "重置调用统计";
        }, 5000);
        return;
      }
      confirmResetStats = false;
      clearTimeout(confirmResetTimer);
      btn.classList.remove("danger");
      btn.textContent = "重置中…";
      btn.disabled = true;
      try {
        await api("stats/reset", { all: true });
        await loadStats();
        notice("已清零历史成功/失败计数与滑动健康窗口，账号凭证与剩余额度保持不变");
      } catch (err) {
        notice("重置统计失败：" + err.message, true);
      } finally {
        btn.textContent = "重置调用统计";
        btn.disabled = false;
      }
    });
    $("exportPoolBtn")?.addEventListener("click", () => exportAccounts("all", "csv"));
    $("exportStatsBtn")?.addEventListener("click", () => {
      const scope = statsFilter === "available" ? "active" : statsFilter;
      void exportAccounts(scope, "csv");
    });
    $("maintCancelBtn")?.addEventListener("click", cancelMaintenanceJob);
    $("syncProviders")?.addEventListener("click", syncProvidersNow);
    $("refreshLimitedQuota")?.addEventListener("click", () => refreshAccounts({ limitedOnly: true, quotaOnly: true }));
    $("refreshStatsQuota")?.addEventListener("click", () => refreshAccounts({ all: true, quotaOnly: true }));
    $("reloadStats")?.addEventListener("click", loadStats);
    $("dailyRange").addEventListener("change", loadDailyStats);
    const toggleStatsQuotaSort = () => {
      statsQuotaSort = statsQuotaSort === "desc" ? "asc"
        : statsQuotaSort === "asc" ? "failRate"
        : statsQuotaSort === "failRate" ? "none"
        : "desc";
      if (lastStatsData) renderStatsView(lastStatsData);
      else syncStatsControls(0, 0);
    };
    $("statsQuotaSortBtn")?.addEventListener("click", toggleStatsQuotaSort);
    $("statsQuotaSortTh")?.addEventListener("click", toggleStatsQuotaSort);
    $("statsProblematicBtn")?.addEventListener("click", () => {
      statsFilter = statsFilter === "problematic" ? "available" : "problematic";
      if (lastStatsData) renderStatsView(lastStatsData);
      else syncStatsControls(0, 0);
    });
    for (const card of document.querySelectorAll("#statsCards [data-stats-filter]")) {
      const applyFilter = () => {
        statsFilter = card.dataset.statsFilter || "available";
        if (lastStatsData) renderStatsView(lastStatsData);
        else syncStatsControls(0, 0);
      };
      card.addEventListener("click", applyFilter);
      card.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          applyFilter();
        }
      });
    }
    syncStatsControls(0, 0);
    $("savePolicy")?.addEventListener("click", savePolicy);
    $("runSweep")?.addEventListener("click", runSweepNow);
    $("testAlertBtn")?.addEventListener("click", testWebhookAlert);
    $("testProxyBtn")?.addEventListener("click", testProxyConnectivity);
    for (const id of [
      "skipRateLimited", "respectPreferredSlot", "sweepEnabled", "sweepPauseDuringImport",
      "sweepAutoRenew", "sweepInterval", "sweepStale", "sweepRenewBeforeHours", "sweepMaxRenewPerSweep",
      "proxyStickyBySlot", "proxyDefault", "proxyPool",
      "alertsEnabled", "alertsOnDeactivated", "alertsWebhookUrl", "alertsMinActive", "alertsMinQuota", "alertsCooldownMinutes",
    ]) {
      const node = $(id);
      if (!node) continue;
      node.addEventListener("input", () => setPolicyDirty(true));
      node.addEventListener("change", () => setPolicyDirty(true));
    }
    $("poolSearchInput")?.addEventListener("input", () => {
      poolSearch = $("poolSearchInput").value || "";
      if (lastPoolData) renderPoolView(lastPoolData);
    });
    $("statsSearchInput")?.addEventListener("input", () => {
      statsSearch = $("statsSearchInput").value || "";
      if (lastStatsData) renderStatsView(lastStatsData);
    });
    $("logSearchInput")?.addEventListener("input", () => {
      logSearch = $("logSearchInput").value || "";
      renderLogs(lastLogEvents);
    });
    $("poolSelectAll")?.addEventListener("change", () => {
      const visible = (lastPoolData?.accounts || []).filter((a) => matchesAccountQuery(a, poolSearch));
      if ($("poolSelectAll").checked) visible.forEach((a) => selectedPoolIds.add(a.id));
      else visible.forEach((a) => selectedPoolIds.delete(a.id));
      if (lastPoolData) renderPoolView(lastPoolData);
    });
    async function runPoolBatch(action) {
      const ids = [...selectedPoolIds];
      if (!ids.length || poolBusy || busy) return;
      setPoolBusyState(true);
      try {
        const proxy = ($("poolProxyInput")?.value || "").trim();
        const res = await api("accounts/batch", { action, ids, proxy });
        if (action === "refresh") {
          await pollMaintenanceStatus();
          return;
        }
        if (action === "remove") selectedPoolIds.clear();
        await loadPool();
        const verb = action === "remove" ? "移除" : action === "priority_on" ? "设为优先" : "取消优先";
        notice(`批量操作完成：已${verb} ${res.affected || ids.length} 个账号`);
      } catch (err) {
        notice("批量操作失败：" + err.message, true);
      } finally {
        setPoolBusyState(false);
      }
    }
    $("batchRefreshBtn")?.addEventListener("click", () => runPoolBatch("refresh"));
    $("batchPriorityOnBtn")?.addEventListener("click", () => runPoolBatch("priority_on"));
    $("batchPriorityOffBtn")?.addEventListener("click", () => runPoolBatch("priority_off"));
    let confirmBatchRemove = false;
    let confirmBatchRemoveTimer = null;
    $("batchRemoveBtn")?.addEventListener("click", async () => {
      const btn = $("batchRemoveBtn");
      if (!btn || !selectedPoolIds.size) return;
      if (!confirmBatchRemove) {
        confirmBatchRemove = true;
        btn.classList.add("danger");
        btn.textContent = `确认移除 (${selectedPoolIds.size})`;
        clearTimeout(confirmBatchRemoveTimer);
        confirmBatchRemoveTimer = setTimeout(() => {
          confirmBatchRemove = false;
          btn.classList.remove("danger");
          btn.textContent = "批量移除";
        }, 5000);
        return;
      }
      confirmBatchRemove = false;
      clearTimeout(confirmBatchRemoveTimer);
      btn.classList.remove("danger");
      btn.textContent = "批量移除";
      await runPoolBatch("remove");
    });
    $("exportBackupBtn")?.addEventListener("click", async () => {
      const pass = $("backupPassphrase")?.value || "";
      if (pass.length < 8) {
        notice("请输入至少 8 位自定义备份口令", true);
        return;
      }
      try {
        const res = await api("backup/export", { passphrase: pass });
        $("backupPassphrase").value = "";
        const blob = new Blob([res.backup], { type: "application/json;charset=utf-8" });
        const link = el("a");
        link.href = URL.createObjectURL(blob);
        link.download = res.filename || "gpt-pool-backup.enc.json";
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
        if ($("backupHint")) $("backupHint").textContent = `已导出加密备份 ${res.filename}（含 ${res.accountCount} 个账号），请妥善保管口令。`;
        notice(`已导出加密备份 ${res.filename}（含 ${res.accountCount} 个账号）`);
      } catch (err) {
        notice("导出加密备份失败：" + err.message, true);
      }
    });
    $("restoreBackupBtn")?.addEventListener("click", () => {
      const pass = $("backupPassphrase")?.value || "";
      if (pass.length < 8) {
        notice("请先输入加密备份时设置的口令（至少 8 位），再选择备份文件", true);
        return;
      }
      $("restoreBackupFile")?.click();
    });
    $("restoreBackupFile")?.addEventListener("change", async (ev) => {
      const file = ev.target.files?.[0];
      ev.target.value = "";
      if (!file) return;
      const pass = $("backupPassphrase")?.value || "";
      if (pass.length < 8) {
        notice("请先输入加密备份口令", true);
        return;
      }
      try {
        const backup = await file.text();
        const res = await api("backup/restore", { passphrase: pass, backup, merge: true });
        $("backupPassphrase").value = "";
        await loadPool();
        if (activeTab === "policy") await loadPolicy();
        const msg = `恢复成功：合并 ${res.restoredAccounts} 个账号${res.restoredProxy ? " · 已恢复加密代理库" : ""}${res.restoredSettings ? " · 已恢复策略设置" : ""}`;
        if ($("backupHint")) $("backupHint").textContent = msg;
        notice(msg);
      } catch (err) {
        notice("恢复加密备份失败：" + err.message, true);
      }
    });
    $("reloadLogs")?.addEventListener("click", loadLogs);
    $("logOnlyFailures")?.addEventListener("change", () => renderLogs(lastLogEvents));
    $("logLimit")?.addEventListener("change", loadLogs);

    // --- web OAuth sign-in -------------------------------------------------
    let oauthPollTimer = null;
    let lastDoneOAuthId = "";
    function stopOAuthPoll() {
      if (oauthPollTimer) { clearInterval(oauthPollTimer); oauthPollTimer = null; }
    }
    function showOAuthResult(kind, text, showPoolBtn = false) {
      const box = $("oauthResult");
      if (!box) return;
      box.className = "oauth-result " + (kind === "ok" ? "ok" : "fail");
      if ($("oauthResultText")) $("oauthResultText").textContent = text;
      hidden("oauthResult", false);
      hidden("oauthViewPool", !showPoolBtn);
    }
    function renderOAuthState(st) {
      if (!st || st.state === "idle" || st.state === "canceled") {
        stopOAuthPoll();
        hidden("oauthBox", true);
        hidden("oauthResult", true);
        hidden("oauthWaitingArea", false);
        if ($("oauthStart")) { $("oauthStart").disabled = false; $("oauthStart").textContent = "生成授权链接"; }
        return;
      }
      hidden("oauthBox", false);
      if (st.url && $("oauthUrlInput")) $("oauthUrlInput").value = st.url;
      const statusEl = $("oauthStatus");
      if (st.state === "waiting") {
        hidden("oauthWaitingArea", false);
        hidden("oauthResult", true);
        if ($("oauthStart")) { $("oauthStart").disabled = false; $("oauthStart").textContent = "重新生成链接"; }
        if (statusEl) {
          statusEl.textContent = st.callbackListening
            ? "等待浏览器完成授权（本地回调 127.0.0.1:1455 已就绪；也可以复制链接到任意浏览器登录）…"
            : "提示：1455 端口被占用或保留。请打开或复制上方链接在浏览器登录后，将跳转后的完整地址粘贴到下方提交。";
        }
      } else if (st.state === "exchanging") {
        hidden("oauthWaitingArea", false);
        hidden("oauthResult", true);
        if (statusEl) statusEl.textContent = "已收到授权回调，正在换取令牌、检测剩余生图额度并入池…";
      } else if (st.state === "done") {
        stopOAuthPoll();
        hidden("oauthWaitingArea", true);
        if ($("oauthStart")) { $("oauthStart").disabled = false; $("oauthStart").textContent = "继续授权下一个号"; }
        if ($("oauthCallbackInput")) $("oauthCallbackInput").value = "";
        const planSeg = st.planType ? ` · ${String(st.planType).toUpperCase()}` : "";
        const quotaSeg = typeof st.imageQuota === "number"
          ? ` · 剩余生图额度 ${st.imageQuota}`
          : (st.quotaChecked ? " · 上游未提供额度" : "");
        const msg = `✓ 网页授权成功：${st.accountLabel || "新账号"}${planSeg}${quotaSeg}，已入池并同步到 Providers`;
        showOAuthResult("ok", msg, true);
        if (st.id !== lastDoneOAuthId) {
          lastDoneOAuthId = st.id || "done";
          notice(msg);
          void loadPool();
        }
      } else if (st.state === "failed") {
        stopOAuthPoll();
        hidden("oauthWaitingArea", false);
        if ($("oauthStart")) { $("oauthStart").disabled = false; $("oauthStart").textContent = "重新生成链接"; }
        const msg = "授权失败：" + (st.error || "请重新生成授权链接重试");
        if (statusEl) statusEl.textContent = msg;
        showOAuthResult("fail", msg, false);
        notice("网页" + msg, true);
      }
    }
    async function pollOAuthStatus() {
      try {
        const st = await api("oauth/status");
        renderOAuthState(st);
      } catch {}
    }
    startWebOAuth = async (accountId) => {
      const btn = $("oauthStart");
      if (btn) { btn.disabled = true; btn.textContent = "正在生成…"; }
      hidden("oauthResult", true);
      try {
        const proxy = ($("proxyInput")?.value || $("poolProxyInput")?.value || "").trim();
        const st = await api("oauth/start", { proxy, ...(typeof accountId === "string" ? { id: accountId } : {}) });
        renderOAuthState(st);
        stopOAuthPoll();
        oauthPollTimer = setInterval(() => { void pollOAuthStatus(); }, 1200);
        notice("已生成网页授权链接：可点击「打开网页授权」或「复制链接」到浏览器登录");
      } catch (err) {
        if (btn) { btn.disabled = false; btn.textContent = "生成授权链接"; }
        showOAuthResult("fail", "无法生成授权链接：" + err.message, false);
        notice("无法生成授权链接：" + err.message, true);
      }
    };
    $("oauthStart")?.addEventListener("click", startWebOAuth);
    $("oauthViewPool")?.addEventListener("click", () => {
      tab("pool");
    });
    $("goOAuth")?.addEventListener("click", () => {
      tab("import");
      $("oauthCard")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
      void startWebOAuth();
    });
    $("oauthOpen")?.addEventListener("click", async () => {
      try {
        await api("oauth/open", {});
        notice("已在系统浏览器中打开授权页面");
      } catch (err) {
        const url = $("oauthUrlInput")?.value || "";
        if (url) window.open(url, "_blank", "noopener,noreferrer");
        notice("请在新打开的页面授权，或点「复制链接」手动打开：" + err.message, true);
      }
    });
    $("oauthCopy")?.addEventListener("click", async () => {
      const url = $("oauthUrlInput")?.value || "";
      if (!url) return;
      try {
        await navigator.clipboard.writeText(url);
        notice("授权链接已复制到剪贴板，可粘贴到任意浏览器或无痕窗口完成登录");
      } catch {
        $("oauthUrlInput").focus();
        $("oauthUrlInput").select();
        document.execCommand?.("copy");
        notice("已选中授权链接，请按 Ctrl+C 复制到浏览器打开");
      }
    });
    $("oauthSubmitCallback")?.addEventListener("click", async () => {
      const raw = ($("oauthCallbackInput")?.value || "").trim();
      if (!raw) {
        showOAuthResult("fail", "请先粘贴浏览器跳转后的回调链接或授权码", false);
        return;
      }
      const btn = $("oauthSubmitCallback");
      if (btn) { btn.disabled = true; btn.textContent = "提交中…"; }
      hidden("oauthResult", true);
      if ($("oauthStatus")) $("oauthStatus").textContent = "正在提交回调、换取令牌并检测剩余生图额度…";
      try {
        const res = await api("oauth/callback", { callbackUrl: raw });
        renderOAuthState(res);
      } catch (err) {
        showOAuthResult("fail", "回调提交失败：" + err.message, false);
        notice("回调提交失败：" + err.message, true);
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = "提交回调"; }
      }
    });
    $("oauthCancel")?.addEventListener("click", async () => {
      stopOAuthPoll();
      try { await api("oauth/cancel", {}); } catch {}
      renderOAuthState({ state: "canceled" });
      notice("已取消网页授权");
    });
    $("copyLogs")?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("logView").innerText);
        notice("日志已复制到剪贴板。");
      } catch {
        notice("复制失败；请手动选中日志文本。", true);
      }
    });
    function refreshOnReturn() {
      loadPendingDraft();
      if (oauthPollTimer) void pollOAuthStatus();
      if (!busy && !poolBusy && Date.now() - lastPoolRefreshAt > 2500) {
        void loadPool();
      }
    }
    window.addEventListener("focus", refreshOnReturn);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) refreshOnReturn();
    });
    window.addEventListener("message", (ev) => {
      if (ev.data?.magpie !== 1) return;
      if (ev.data?.event === "visibility" && ev.data?.data?.visible === true) {
        refreshOnReturn();
        return;
      }
      if (ev.data?.event === "action") {
        const id = ev.data?.data?.id;
        if (id === "manage-pool") tab("pool");
        else if (id === "stats") tab("stats");
        else if (id === "batch-import") {
          tab("import");
          loadPendingDraft();
          $("pasteAccounts").focus();
        }
      }
    });
    if (location.hash === "#action=manage-pool") tab("pool");
    else if (location.hash === "#action=stats") tab("stats");
    else if (location.hash === "#action=batch-import") $("pasteAccounts").focus();
    updateLineCounter();
    setBusy(false);
    loadPendingDraft();
    loadPool();
    status();
    void pollMaintenanceStatus({ resumeOnly: true });
  }
  setup();
})();
