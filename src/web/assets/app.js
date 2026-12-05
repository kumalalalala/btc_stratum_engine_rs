(function () {
  "use strict";

  const MAX_HISTORY_POINTS = 60;
  const hashrateHistory = [];
  let latestState = null;
  let wifAutoHideTimer = null;
  let wifCountdownTimer = null;
  let wifSecondsLeft = 0;
  let currentWif = "";
  let fallbackPollTimer = null;
  let eventSource = null;

  const formDirty = {
    pool: false,
    diff: false,
    worker: false
  };

  function resetFormDirty() {
    formDirty.pool = false;
    formDirty.diff = false;
    formDirty.worker = false;
  }

  const el = {
    alertBanner: document.getElementById("alert-banner"),
    alertMessage: document.getElementById("alert-message"),
    btnDismissAlert: document.getElementById("btn-dismiss-alert"),

    pillEngine: document.getElementById("pill-engine"),
    pillEngineText: document.getElementById("pill-engine-text"),
    pillPool: document.getElementById("pill-pool"),
    pillPoolText: document.getElementById("pill-pool-text"),
    pillAudit: document.getElementById("pill-audit"),
    pillAuditText: document.getElementById("pill-audit-text"),
    pillHeightText: document.getElementById("pill-height-text"),

    kpiTotalGhs: document.getElementById("kpi-total-ghs"),
    kpiBreakdown: document.getElementById("kpi-breakdown"),
    kpiSmoothedGhs: document.getElementById("kpi-smoothed-ghs"),
    kpiPeakGhs: document.getElementById("kpi-peak-ghs"),
    kpiAccepted: document.getElementById("kpi-accepted"),
    kpiRejected: document.getElementById("kpi-rejected"),
    kpiStale: document.getElementById("kpi-stale"),
    kpiBestDiff: document.getElementById("kpi-best-diff"),
    kpiSessionDiff: document.getElementById("kpi-session-diff"),

    chartArea: document.getElementById("chart-area"),
    chartLine: document.getElementById("chart-line"),
    chartScaleMax: document.getElementById("chart-scale-max"),

    activityCount: document.getElementById("activity-count"),
    activityFeed: document.getElementById("activity-feed"),

    walletStatusBadge: document.getElementById("wallet-status-badge"),
    btnWalletGen: document.getElementById("btn-wallet-gen"),
    btnWalletLoad: document.getElementById("btn-wallet-load"),
    walletAddress: document.getElementById("wallet-address"),
    btnCopyAddr: document.getElementById("btn-copy-addr"),
    walletPubkey: document.getElementById("wallet-pubkey"),
    btnOpenWif: document.getElementById("btn-open-wif"),
    wifPanel: document.getElementById("wif-panel"),
    wifConfirmCheck: document.getElementById("wif-confirm-check"),
    btnWifReveal: document.getElementById("btn-wif-reveal"),
    btnWifClose: document.getElementById("btn-wif-close"),
    wifSecretBox: document.getElementById("wif-secret-box"),
    wifValue: document.getElementById("wif-value"),
    wifCountdown: document.getElementById("wif-countdown"),
    btnCopyWif: document.getElementById("btn-copy-wif"),
    btnHideWif: document.getElementById("btn-hide-wif"),

    gpuBadge: document.getElementById("gpu-badge"),
    gpuDetail: document.getElementById("gpu-detail"),
    chkGpu: document.getElementById("chk-gpu"),
    btnToggleGpu: document.getElementById("btn-toggle-gpu"),

    cpuBadge: document.getElementById("cpu-badge"),
    cpuDetail: document.getElementById("cpu-detail"),
    chkCpu: document.getElementById("chk-cpu"),
    btnToggleCpu: document.getElementById("btn-toggle-cpu"),

    btnStartMining: document.getElementById("btn-start-mining"),
    btnStopMining: document.getElementById("btn-stop-mining"),

    configForm: document.getElementById("config-form"),
    poolPreset: document.getElementById("pool-preset"),
    inputPool: document.getElementById("input-pool"),
    inputDiff: document.getElementById("input-diff"),
    inputWorker: document.getElementById("input-worker"),
    configFeedback: document.getElementById("config-feedback")
  };

  function showBanner(msg, isWarn) {
    el.alertMessage.textContent = msg;
    el.alertBanner.classList.toggle("is-warn", Boolean(isWarn));
    el.alertBanner.classList.remove("hidden");
  }

  function hideBanner() {
    el.alertBanner.classList.add("hidden");
    el.alertMessage.textContent = "";
  }

  function formatGhs(val) {
    const n = Number(val);
    if (!Number.isFinite(n) || n < 0) return "0.000";
    return n >= 10 ? n.toFixed(2) : n.toFixed(3);
  }

  function formatDiff(val) {
    const n = Number(val);
    if (!Number.isFinite(n) || n <= 0) return "0.000";
    if (n >= 1e9) return (n / 1e9).toFixed(2) + "G";
    if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1e3) return (n / 1e3).toFixed(2) + "K";
    return n >= 10 ? n.toFixed(2) : n.toFixed(4);
  }

  function formatInt(val) {
    const n = Number(val);
    if (!Number.isFinite(n)) return "0";
    return Math.trunc(n).toLocaleString();
  }

  function setPill(pillEl, variant, textEl, text) {
    pillEl.className = "pill " + variant;
    textEl.textContent = text;
  }

  async function apiPost(url, payload) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {})
    });
    const text = await res.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {
        data = { error: text };
      }
    }
    if (!res.ok) {
      throw new Error(data.error || ("Request failed with status " + res.status));
    }
    return data;
  }

  function clearWifSecret() {
    if (wifAutoHideTimer) {
      clearTimeout(wifAutoHideTimer);
      wifAutoHideTimer = null;
    }
    if (wifCountdownTimer) {
      clearInterval(wifCountdownTimer);
      wifCountdownTimer = null;
    }
    currentWif = "";
    wifSecondsLeft = 0;
    el.wifValue.textContent = "";
    el.wifSecretBox.classList.add("hidden");
    el.wifConfirmCheck.checked = false;
    el.btnWifReveal.disabled = true;
  }

  function closeWifPanel() {
    clearWifSecret();
    el.wifPanel.classList.add("hidden");
  }

  function startWifCountdown() {
    if (wifAutoHideTimer) clearTimeout(wifAutoHideTimer);
    if (wifCountdownTimer) clearInterval(wifCountdownTimer);
    wifSecondsLeft = 30;
    el.wifCountdown.textContent = "Auto-hiding in " + wifSecondsLeft + "s";
    wifCountdownTimer = setInterval(function () {
      wifSecondsLeft -= 1;
      if (wifSecondsLeft <= 0) {
        clearWifSecret();
      } else {
        el.wifCountdown.textContent = "Auto-hiding in " + wifSecondsLeft + "s";
      }
    }, 1000);
    wifAutoHideTimer = setTimeout(clearWifSecret, 30000);
  }

  function updateChart(totalGhs, serverHistory) {
    if (Array.isArray(serverHistory) && serverHistory.length > 0 && hashrateHistory.length === 0) {
      for (let i = 0; i < serverHistory.length; i += 1) {
        const pt = serverHistory[i];
        const v = Number(pt && pt.total_ghs);
        if (Number.isFinite(v) && v >= 0) {
          hashrateHistory.push(v);
        }
      }
    }
    const sample = Number(totalGhs);
    hashrateHistory.push(Number.isFinite(sample) && sample >= 0 ? sample : 0);
    while (hashrateHistory.length > MAX_HISTORY_POINTS) {
      hashrateHistory.shift();
    }

    const pts = hashrateHistory.length >= 2 ? hashrateHistory : [0, hashrateHistory[0] || 0];
    let maxVal = 0.1;
    for (let i = 0; i < pts.length; i += 1) {
      if (pts[i] > maxVal) maxVal = pts[i];
    }
    const scaleMax = Math.max(0.1, maxVal * 1.18);
    el.chartScaleMax.textContent = "Scale: " + formatGhs(scaleMax) + " GH/s";

    const width = 720;
    const bottomY = 210;
    const topY = 18;
    const spanY = bottomY - topY;
    const n = pts.length;

    let lineD = "";
    let lastX = 0;
    for (let i = 0; i < n; i += 1) {
      const x = (i / Math.max(1, n - 1)) * width;
      const ratio = Math.min(1, Math.max(0, pts[i] / scaleMax));
      const y = bottomY - ratio * spanY;
      lineD += (i === 0 ? "M" : " L") + x.toFixed(1) + " " + y.toFixed(1);
      lastX = x;
    }

    const areaD = lineD + " L" + lastX.toFixed(1) + " " + bottomY + " L0 " + bottomY + " Z";
    el.chartLine.setAttribute("d", lineD);
    el.chartArea.setAttribute("d", areaD);
  }

  function renderActivity(entries) {
    const list = Array.isArray(entries) ? entries : [];
    el.activityCount.textContent = list.length + (list.length === 1 ? " event" : " events");
    el.activityFeed.textContent = "";

    if (list.length === 0) {
      const li = document.createElement("li");
      li.className = "activity-empty";
      li.textContent = "No activity recorded yet.";
      el.activityFeed.appendChild(li);
      return;
    }

    const startIdx = Math.max(0, list.length - 80);
    for (let i = list.length - 1; i >= startIdx; i -= 1) {
      const entry = list[i] || {};
      const li = document.createElement("li");
      li.className = "activity-item";

      const main = document.createElement("div");
      main.className = "activity-main";

      const cat = document.createElement("span");
      const level = String(entry.level || "info").toLowerCase();
      cat.className = "activity-cat level-" + level;
      cat.textContent = String(entry.category || "system");

      const msg = document.createElement("span");
      msg.className = "activity-msg";
      msg.textContent = String(entry.message || "");

      const ts = document.createElement("span");
      ts.className = "activity-time mono";
      const rawTs = String(entry.timestamp || "");
      ts.textContent = rawTs.length >= 19 ? rawTs.slice(11, 19) : rawTs;

      main.appendChild(cat);
      main.appendChild(msg);
      li.appendChild(main);
      li.appendChild(ts);
      el.activityFeed.appendChild(li);
    }
  }

  function syncFormFromPool(pool) {
    if (!pool) return;
    const active = document.activeElement;
    if (!formDirty.pool && active !== el.inputPool && active !== el.poolPreset && pool.endpoint) {
      el.inputPool.value = pool.endpoint;
      if (pool.endpoint === "public-pool.io:3333" || pool.endpoint === "solo.ckpool.org:3333") {
        el.poolPreset.value = pool.endpoint;
      } else {
        el.poolPreset.value = "custom";
      }
    }
    if (!formDirty.diff && active !== el.inputDiff && typeof pool.suggested_diff === "number") {
      el.inputDiff.value = String(pool.suggested_diff);
    }
    if (!formDirty.worker && active !== el.inputWorker && pool.worker) {
      el.inputWorker.value = pool.worker;
    }
  }

  function renderState(state) {
    if (!state || typeof state !== "object") return;
    latestState = state;

    const wallet = state.wallet || {};
    const mining = state.mining || {};
    const hashrate = state.hashrate || {};
    const shares = state.shares || {};
    const pool = state.pool || {};
    const stratum = state.stratum || {};
    const network = state.network || {};
    const audit = state.coinbase_audit || {};

    const gpuActive = Boolean(mining.gpu_active);
    const cpuActive = Boolean(mining.cpu_active);
    const anyMining = gpuActive || cpuActive;

    if (anyMining) {
      setPill(el.pillEngine, "pill-violet", el.pillEngineText, "Mining Active");
    } else {
      setPill(el.pillEngine, "pill-neutral", el.pillEngineText, "Idle");
    }

    if (stratum.connected || pool.connected) {
      setPill(el.pillPool, "pill-ok", el.pillPoolText, "Pool: Connected");
    } else if (anyMining) {
      setPill(el.pillPool, "pill-warn", el.pillPoolText, "Pool: Connecting");
    } else {
      setPill(el.pillPool, "pill-neutral", el.pillPoolText, "Pool: Disconnected");
    }

    const auditVal = typeof stratum.audit_passed === "boolean" ? stratum.audit_passed : audit.passed;
    if (auditVal === true) {
      setPill(el.pillAudit, "pill-ok", el.pillAuditText, "Payout Audit: Verified");
    } else if (auditVal === false) {
      setPill(el.pillAudit, "pill-err", el.pillAuditText, "Payout Audit: Blocked");
    } else {
      setPill(el.pillAudit, "pill-neutral", el.pillAuditText, "Payout Audit: Pending");
    }

    if (typeof network.block_height === "number") {
      el.pillHeightText.textContent = "Block #" + formatInt(network.block_height);
    } else {
      el.pillHeightText.textContent = "Block —";
    }

    el.kpiTotalGhs.textContent = formatGhs(hashrate.total_ghs);
    el.kpiBreakdown.textContent =
      "GPU " + formatGhs(hashrate.gpu_ghs) + " · CPU " + formatGhs(hashrate.cpu_ghs) + " GH/s";
    el.kpiSmoothedGhs.textContent = formatGhs(hashrate.smoothed_ghs);
    el.kpiPeakGhs.textContent = formatGhs(hashrate.peak_ghs);
    el.kpiAccepted.textContent = formatInt(shares.accepted);
    el.kpiRejected.textContent = formatInt(shares.rejected);
    el.kpiStale.textContent = formatInt(shares.stale);
    el.kpiBestDiff.textContent = formatDiff(shares.best_diff);

    const sessionDiff = (stratum.connected || pool.connected)
      ? (typeof pool.session_diff === "number" ? pool.session_diff : stratum.current_difficulty)
      : null;
    el.kpiSessionDiff.textContent =
      typeof sessionDiff === "number" && sessionDiff > 0 ? formatDiff(sessionDiff) : "—";

    updateChart(hashrate.total_ghs, hashrate.history);

    const walletLoaded = Boolean(wallet.loaded && wallet.address);
    el.walletStatusBadge.textContent = walletLoaded ? "Loaded" : "Not Loaded";
    el.walletStatusBadge.className = walletLoaded ? "badge badge-active" : "badge";
    el.walletAddress.textContent = walletLoaded ? wallet.address : "No active wallet";
    el.walletPubkey.textContent = walletLoaded && wallet.pubkey_hex ? wallet.pubkey_hex : "—";
    el.btnCopyAddr.disabled = !walletLoaded;
    el.btnOpenWif.disabled = !walletLoaded;
    if (!walletLoaded) {
      closeWifPanel();
    }

    const gpuAvailable = mining.gpu_available !== false;
    el.gpuBadge.textContent = gpuActive ? "Running" : (gpuAvailable ? "Ready" : "Unavailable");
    el.gpuBadge.className = gpuActive ? "badge badge-active" : (gpuAvailable ? "badge" : "badge badge-err");
    el.gpuDetail.textContent = mining.gpu_name
      ? mining.gpu_name + " · " + formatGhs(hashrate.gpu_ghs) + " GH/s"
      : (mining.gpu_error || "GPU worker ready");
    el.btnToggleGpu.textContent = gpuActive ? "Stop GPU" : "Start GPU";
    el.btnToggleGpu.disabled = !gpuAvailable && !gpuActive;
    if (!gpuAvailable) {
      el.chkGpu.checked = false;
      el.chkGpu.disabled = true;
    } else {
      el.chkGpu.disabled = false;
    }

    el.cpuBadge.textContent = cpuActive ? "Running" : "Ready";
    el.cpuBadge.className = cpuActive ? "badge badge-active" : "badge";
    const threads = mining.cpu_threads || 0;
    el.cpuDetail.textContent = threads + " threads · " + formatGhs(hashrate.cpu_ghs) + " GH/s";
    el.btnToggleCpu.textContent = cpuActive ? "Stop CPU" : "Start CPU";

    syncFormFromPool(pool);
    renderActivity(state.activity);
  }

  async function refreshState() {
    try {
      const res = await fetch("/api/state", { cache: "no-store" });
      if (!res.ok) throw new Error("State request failed: " + res.status);
      const data = await res.json();
      renderState(data);
    } catch (err) {
      showBanner(err.message || "Unable to reach local server", true);
    }
  }

  function startFallbackPolling() {
    if (fallbackPollTimer) return;
    fallbackPollTimer = setInterval(refreshState, 2000);
  }

  function stopFallbackPolling() {
    if (fallbackPollTimer) {
      clearInterval(fallbackPollTimer);
      fallbackPollTimer = null;
    }
  }

  function connectSse() {
    if (eventSource) {
      eventSource.close();
    }
    eventSource = new EventSource("/api/events");
    eventSource.onopen = function () {
      stopFallbackPolling();
      hideBanner();
    };
    eventSource.addEventListener("state", function (ev) {
      stopFallbackPolling();
      hideBanner();
      try {
        renderState(JSON.parse(ev.data));
      } catch (_) {
        // Ignore malformed event payload
      }
    });
    eventSource.onerror = function () {
      showBanner("Live stream reconnecting…", true);
      startFallbackPolling();
    };
  }

  function readPoolConfigFromInputs() {
    const pool = el.inputPool.value.trim();
    const diff = Number(el.inputDiff.value);
    const worker = el.inputWorker.value.trim();
    return {
      pool: pool,
      suggested_diff: diff,
      worker: worker
    };
  }

  el.btnDismissAlert.addEventListener("click", hideBanner);

  el.btnWalletGen.addEventListener("click", async function () {
    clearWifSecret();
    try {
      const st = await apiPost("/api/wallet/generate", {});
      hideBanner();
      renderState(st);
    } catch (err) {
      showBanner(err.message, false);
    }
  });

  el.btnWalletLoad.addEventListener("click", async function () {
    clearWifSecret();
    try {
      const st = await apiPost("/api/wallet/load", {});
      hideBanner();
      renderState(st);
    } catch (err) {
      showBanner(err.message, false);
    }
  });

  el.btnCopyAddr.addEventListener("click", async function () {
    const addr = latestState && latestState.wallet && latestState.wallet.address;
    if (!addr || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(addr);
      el.btnCopyAddr.textContent = "Copied";
      setTimeout(function () {
        el.btnCopyAddr.textContent = "Copy";
      }, 1500);
    } catch (_) {
      showBanner("Clipboard copy denied by browser", true);
    }
  });

  el.btnOpenWif.addEventListener("click", function () {
    if (el.wifPanel.classList.contains("hidden")) {
      el.wifPanel.classList.remove("hidden");
    } else {
      closeWifPanel();
    }
  });

  el.wifConfirmCheck.addEventListener("change", function () {
    el.btnWifReveal.disabled = !el.wifConfirmCheck.checked;
  });

  el.btnWifReveal.addEventListener("click", async function () {
    if (!el.wifConfirmCheck.checked) return;
    try {
      const res = await apiPost("/api/wallet/reveal-wif", { confirm: true });
      currentWif = res.wif || "";
      el.wifValue.textContent = currentWif;
      el.wifSecretBox.classList.remove("hidden");
      startWifCountdown();
    } catch (err) {
      showBanner(err.message, false);
    }
  });

  el.btnCopyWif.addEventListener("click", async function () {
    if (!currentWif || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(currentWif);
      el.btnCopyWif.textContent = "Copied";
      setTimeout(function () {
        el.btnCopyWif.textContent = "Copy WIF";
      }, 1500);
    } catch (_) {
      showBanner("Clipboard copy denied by browser", true);
    }
  });

  el.btnHideWif.addEventListener("click", clearWifSecret);
  el.btnWifClose.addEventListener("click", closeWifPanel);

  el.btnToggleGpu.addEventListener("click", async function () {
    const active = Boolean(latestState && latestState.mining && latestState.mining.gpu_active);
    try {
      if (active) {
        const st = await apiPost("/api/mining/stop", { gpu: true, cpu: false });
        renderState(st);
      } else {
        const cfg = readPoolConfigFromInputs();
        const st = await apiPost("/api/mining/start", {
          gpu: true,
          cpu: false,
          pool: cfg.pool,
          suggested_diff: cfg.suggested_diff,
          worker: cfg.worker
        });
        resetFormDirty();
        renderState(st);
      }
      hideBanner();
    } catch (err) {
      showBanner(err.message, false);
    }
  });

  el.btnToggleCpu.addEventListener("click", async function () {
    const active = Boolean(latestState && latestState.mining && latestState.mining.cpu_active);
    try {
      if (active) {
        const st = await apiPost("/api/mining/stop", { gpu: false, cpu: true });
        renderState(st);
      } else {
        const cfg = readPoolConfigFromInputs();
        const st = await apiPost("/api/mining/start", {
          gpu: false,
          cpu: true,
          pool: cfg.pool,
          suggested_diff: cfg.suggested_diff,
          worker: cfg.worker
        });
        resetFormDirty();
        renderState(st);
      }
      hideBanner();
    } catch (err) {
      showBanner(err.message, false);
    }
  });

  el.btnStartMining.addEventListener("click", async function () {
    const cfg = readPoolConfigFromInputs();
    try {
      const st = await apiPost("/api/mining/start", {
        gpu: Boolean(el.chkGpu.checked),
        cpu: Boolean(el.chkCpu.checked),
        pool: cfg.pool,
        suggested_diff: cfg.suggested_diff,
        worker: cfg.worker
      });
      resetFormDirty();
      hideBanner();
      renderState(st);
    } catch (err) {
      showBanner(err.message, false);
    }
  });

  el.btnStopMining.addEventListener("click", async function () {
    try {
      const st = await apiPost("/api/mining/stop", { gpu: true, cpu: true });
      hideBanner();
      renderState(st);
    } catch (err) {
      showBanner(err.message, false);
    }
  });

  el.poolPreset.addEventListener("change", function () {
    formDirty.pool = true;
    if (el.poolPreset.value !== "custom") {
      el.inputPool.value = el.poolPreset.value;
    }
  });

  function onPoolInputEdit() {
    formDirty.pool = true;
    const val = el.inputPool.value.trim();
    if (val === "public-pool.io:3333" || val === "solo.ckpool.org:3333") {
      el.poolPreset.value = val;
    } else {
      el.poolPreset.value = "custom";
    }
  }

  el.inputPool.addEventListener("input", onPoolInputEdit);
  el.inputPool.addEventListener("change", onPoolInputEdit);

  el.inputDiff.addEventListener("input", function () {
    formDirty.diff = true;
  });
  el.inputDiff.addEventListener("change", function () {
    formDirty.diff = true;
  });

  el.inputWorker.addEventListener("input", function () {
    formDirty.worker = true;
  });
  el.inputWorker.addEventListener("change", function () {
    formDirty.worker = true;
  });

  el.configForm.addEventListener("reset", function () {
    resetFormDirty();
  });

  el.configForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    const cfg = readPoolConfigFromInputs();
    el.configFeedback.textContent = "Applying…";
    try {
      const st = await apiPost("/api/config", cfg);
      resetFormDirty();
      el.configFeedback.textContent = "Configuration saved";
      hideBanner();
      renderState(st);
      setTimeout(function () {
        el.configFeedback.textContent = "";
      }, 2500);
    } catch (err) {
      el.configFeedback.textContent = "";
      showBanner(err.message, false);
    }
  });

  refreshState();
  connectSse();
})();
