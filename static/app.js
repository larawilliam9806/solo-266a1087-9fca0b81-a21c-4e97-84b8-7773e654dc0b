"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const familyLabels = { ipv6: "IPv6", ipv4: "IPv4" };

const fetchReasonText = {
  version_mismatch: "版本与清单不符",
  unexpected_status: "HTTP 状态不符",
  bad_content_range: "返回区间不符",
  short_body: "正文实收字节与区间不符",
  transfer_interrupted: "传输中断",
  tls_failed: "TLS/证书校验失败",
  timeout: "超出时限",
  cancelled: "另一路失败后终止",
};

function fmtBytes(value) {
  if (value === null || value === undefined) return "—";
  return `${value} 字节`;
}

function verdictText(verdict) {
  switch (verdict) {
    case "ipv6": return "IPv6 连接获胜，已发出唯一下载请求";
    case "ipv4": return "IPv4 连接获胜，已发出唯一下载请求";
    case "none": return "总时限内没有可用连接，两路已关闭，本轮未发出下载请求";
    default: return "尚未运行";
  }
}

function verdictClass(verdict) {
  if (verdict === "ipv6") return "ok";
  if (verdict === "ipv4") return "warn";
  if (verdict === "none") return "bad";
  return "";
}

function fmtMs(value) {
  return value === null || value === undefined ? "—" : `${value} ms`;
}

function endpointProfile(endpoint) {
  return {
    handshake_delay: Number(endpoint.profile.handshake_delay) || 0,
    fail_handshake: endpoint.profile.fail_handshake,
    bad_certificate: endpoint.profile.bad_certificate,
    refuse_connections: endpoint.profile.refuse_connections,
  };
}

function readForm() {
  const form = $("#round-form");
  const value = (name) => form.elements[name];
  const payload = {
    backup_delay: Number(value("backup_delay").value),
    total_deadline: Number(value("total_deadline").value),
  };
  for (const name of ["ipv6", "ipv4"]) {
    payload[name] = {
      handshake_delay: Number(value(`${name}_handshake_delay`).value) || 0,
      fail_handshake: value(`${name}_fail_handshake`).checked,
      bad_certificate: value(`${name}_bad_certificate`).checked,
      refuse_connections: value(`${name}_refuse_connections`).checked,
    };
  }
  return payload;
}

function renderEndpoints(state) {
  for (const name of ["ipv6", "ipv4"]) {
    const endpoint = state[name];
    if (!endpoint) continue;
    const row = $(`tr[data-endpoint="${name}"]`);
    if (row) {
      const set = (field, text) => {
        const cell = $(`[data-field="${field}"]`, row);
        if (cell) cell.textContent = text;
      };
      set("connections_accepted", endpoint.connections_accepted);
      set("handshakes_ok", endpoint.handshakes_ok);
      set("handshakes_failed", endpoint.handshakes_failed);
      set("requests", endpoint.requests);
      const addr = $(".mono", row);
      if (addr) {
        addr.innerHTML = `[${endpoint.host}]:${endpoint.port}` +
          (endpoint.listening ? "" : ' <span class="bad">未监听</span>');
      }
    }
    const fieldset = $(`#round-form fieldset[data-endpoint="${name}"]`);
    if (fieldset && !fieldset.dataset.touched) {
      const profile = endpoint.profile;
      $('input[name="' + name + '_handshake_delay"]', fieldset).value = profile.handshake_delay;
      $('input[name="' + name + '_fail_handshake"]', fieldset).checked = profile.fail_handshake;
      $('input[name="' + name + '_bad_certificate"]', fieldset).checked = profile.bad_certificate;
      $('input[name="' + name + '_refuse_connections"]', fieldset).checked = profile.refuse_connections;
    }
  }
}

function renderAttempts(result) {
  const attempts = result ? result.attempts : [];
  for (const name of ["ipv6", "ipv4"]) {
    const card = $(`#dial-${name}`);
    if (!card) continue;
    const attempt = attempts.find((a) => a.family === name);
    const facts = $("dl", card);
    const events = $(".events", card);
    facts.innerHTML = "";
    events.innerHTML = "";
    card.classList.remove("win", "lose");
    if (!attempt) {
      facts.innerHTML = '<dt>状态</dt><dd>未运行</dd>';
      continue;
    }
    if (attempt.verdict === "won") card.classList.add("win");
    else if (attempt.scheduled) card.classList.add("lose");

    const rows = [];
    if (!attempt.scheduled) {
      rows.push(["状态", "未拨号"]);
      if (attempt.detail) rows.push(["说明", attempt.detail]);
    } else {
      rows.push(["开始于", attempt.started_after_ms === null ? "—" : `本轮 ${attempt.started_after_ms} ms`]);
      rows.push(["触发", attempt.trigger || "—"]);
      rows.push(["TCP 连接", fmtMs(attempt.connect_ms)]);
      rows.push(["TLS 握手", fmtMs(attempt.handshake_ms)]);
      rows.push(["结果", attempt.verdict]);
      if (attempt.detail) rows.push(["说明", attempt.detail]);
    }
    for (const [term, value] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = term;
      const dd = document.createElement("dd");
      dd.textContent = value;
      facts.append(dt, dd);
    }
    for (const error of attempt.cert_errors || []) {
      const li = document.createElement("li");
      li.textContent = `证书错误：${error}`;
      events.append(li);
    }
  }

  const timeline = $("#timeline");
  timeline.innerHTML = "";
  for (const entry of (result && result.timeline) || []) {
    const li = document.createElement("li");
    li.textContent = `${entry.at_ms.toFixed(1).padStart(7, " ")} ms  ${entry.message}`;
    timeline.append(li);
  }

  const verdict = $("#verdict");
  const value = result ? result.verdict : null;
  verdict.textContent = verdictText(value);
  verdict.className = `verdict ${verdictClass(value)}`;
  if (result) verdict.classList.remove("hidden");
  else verdict.classList.add("hidden");
}

function renderRequests(state) {
  const body = $("#request-summary");
  body.innerHTML = "";
  for (const name of ["ipv6", "ipv4"]) {
    const endpoint = state[name];
    if (!endpoint) continue;
    const tr = document.createElement("tr");

    const nameCell = document.createElement("td");
    nameCell.textContent = familyLabels[name];
    const countCell = document.createElement("td");
    countCell.className = "requests";
    countCell.textContent = String(endpoint.requests);
    const detailCell = document.createElement("td");
    detailCell.className = "mono";
    if (endpoint.connections.length === 0) {
      detailCell.textContent = "无连接";
    } else {
      detailCell.textContent = endpoint.connections.map((c) =>
        `#${c.seq} ${c.stage}${c.handshake_ok ? " 握手成功" : ""}` +
        `${c.requests ? ` 请求×${c.requests}` : ""}` +
        `${c.tls_ms !== null ? ` ${c.tls_ms}ms` : ""}`
      ).join("；");
    }
    tr.append(nameCell, countCell, detailCell);
    body.append(tr);
  }
}

function renderAll(state) {
  renderEndpoints(state);
  renderRequests(state);
}

async function postJson(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const data = await response.json();
  if (!response.ok || data.ok === false) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

const runButton = $("#run");
const resetButton = $("#reset");
const statusLine = $("#status");

runButton.addEventListener("click", async () => {
  const payload = readForm();
  runButton.disabled = true;
  resetButton.disabled = true;
  statusLine.textContent = "本轮进行中…";
  try {
    const data = await postJson("/run", payload);
    renderAll(data);
    renderAttempts(data.result);
    statusLine.textContent = `本轮完成，用时 ${data.result.duration_ms} ms`;
  } catch (error) {
    statusLine.textContent = `本轮失败：${error.message}`;
  } finally {
    runButton.disabled = false;
    resetButton.disabled = false;
  }
});

resetButton.addEventListener("click", async () => {
  runButton.disabled = true;
  try {
    const data = await postJson("/reset");
    renderAll(data);
    renderAttempts(null);
    statusLine.textContent = "计数已清零";
  } catch (error) {
    statusLine.textContent = `清零失败：${error.message}`;
  } finally {
    runButton.disabled = false;
  }
});

for (const input of $$("#round-form input")) {
  input.addEventListener("input", () => {
    const fieldset = input.closest("fieldset");
    if (fieldset) fieldset.dataset.touched = "1";
  });
}

function readFetchForm() {
  const payload = {};
  const selected = $('input[name="target_version"]:checked');
  payload.version = selected ? selected.value : null;
  for (const name of ["ipv6", "ipv4"]) {
    payload[name] = {
      served_version: $(`select[name="${name}_served_version"]`).value,
      range_override: $(`input[name="${name}_range_override"]`).value.trim(),
      interrupt_after: Number($(`input[name="${name}_interrupt_after"]`).value) || 0,
    };
  }
  return payload;
}

function fetchRouteFacts(route) {
  const rows = [];
  const statusText = {
    ok: "已完成并校验",
    failed: "失败",
    fetching: "拉取中",
    ready: "预检通过",
    abandoned: "本轮终止",
    not_run: "未运行",
  };
  rows.push(["结果", statusText[route.status] || route.status]);
  rows.push(["请求区间", route.requested_range || "—"]);
  rows.push(["返回区间", route.content_range || "—"]);
  rows.push(["Content-Length", fmtBytes(route.content_length)]);
  rows.push(["实收字节数", fmtBytes(route.received)]);
  rows.push(["HTTP 状态", route.status_code === null ? "—" : String(route.status_code)]);
  rows.push(["ETag", route.etag || "—"]);
  rows.push(["耗时", fmtMs(route.elapsed_ms)]);
  rows.push(["首字节", fmtMs(route.first_byte_ms)]);
  if (route.sha256) rows.push(["本路 SHA-256", route.sha256]);
  if (route.detail) rows.push(["说明", route.detail]);
  if (route.reason) rows.push(["失败原因", fetchReasonText[route.reason] || route.reason]);
  return rows;
}

function renderFetchRoute(cardId, route) {
  const card = $(`#${cardId}`);
  if (!card) return;
  const facts = $("dl", card);
  facts.innerHTML = "";
  card.classList.remove("win", "lose");
  const rows = route ? fetchRouteFacts(route) : [["结果", "未运行"]];
  if (route && route.status === "ok") card.classList.add("win");
  if (route && route.status === "failed") card.classList.add("lose");
  for (const [term, value] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = term;
    const dd = document.createElement("dd");
    dd.textContent = value;
    if (value && value.length > 40) dd.classList.add("mono", "break");
    facts.append(dt, dd);
  }
}

function renderFetchResult(result) {
  const verdict = $("#fetch-verdict");
  const packageBox = $("#fetch-package");
  const routes = (result && result.routes) || [];
  renderFetchRoute("fetch-ipv6", routes.find((r) => r.family === "ipv6"));
  renderFetchRoute("fetch-ipv4", routes.find((r) => r.family === "ipv4"));

  const timeline = $("#fetch-timeline");
  timeline.innerHTML = "";
  for (const entry of (result && result.timeline) || []) {
    const li = document.createElement("li");
    li.textContent = `${entry.at_ms.toFixed(1).padStart(7, " ")} ms  ${entry.message}`;
    timeline.append(li);
  }

  if (!result) {
    verdict.className = "verdict hidden";
    verdict.textContent = "";
    packageBox.classList.add("hidden");
    return;
  }

  verdict.classList.remove("hidden");
  if (result.ok) {
    verdict.className = "verdict ok";
    verdict.textContent = `合包成功：两路各半，整包长度与 SHA-256 均与清单一致。${result.cleanup}`;
  } else {
    verdict.className = "verdict bad";
    const routeLabel = result.failed_route === "combined" ? "合包校验"
      : (familyLabels[result.failed_route] || result.failed_route);
    verdict.textContent =
      `试拉失败（${routeLabel}）：${result.reason_text || result.reason}——${result.detail}。${result.cleanup}`;
  }

  if (result.ok) {
    packageBox.classList.remove("hidden");
    const facts = $("dl", packageBox);
    facts.innerHTML = "";
    const rows = [
      ["文件名", result.download_name],
      ["长度", fmtBytes(result.combined_length)],
      ["SHA-256", result.combined_sha256],
      ["清单 SHA-256", result.version.sha256],
      ["用时", fmtMs(result.duration_ms)],
    ];
    for (const [term, value] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = term;
      const dd = document.createElement("dd");
      dd.textContent = value;
      dd.className = "mono break";
      facts.append(dt, dd);
    }
    $("#fetch-download").dataset.url = `/fetch/download?round=${result.round_id || ""}`;
  } else {
    packageBox.classList.add("hidden");
  }
}

let fetchPoll = null;
let fetchActive = false;

function stopFetchPolling() {
  if (fetchPoll !== null) {
    clearInterval(fetchPoll);
    fetchPoll = null;
  }
}

async function refreshFetchProgress() {
  try {
    const state = await (await fetch("/state")).json();
    if (state.fetch_progress) {
      for (const route of Object.values(state.fetch_progress)) {
        renderFetchRoute(`fetch-${route.family}`, route);
      }
    }
    if (!state.fetch_running) {
      stopFetchPolling();
      fetchActive = false;
      $("#fetch-run").disabled = false;
      $("#fetch-status").textContent = state.fetch_result && state.fetch_result.ok
        ? "分段下载完成"
        : "分段下载结束";
      if (state.fetch_result) renderFetchResult(state.fetch_result);
    }
  } catch (_) {
    /* keep polling; a transient error does not end the round */
  }
}

$("#fetch-run").addEventListener("click", async () => {
  if (fetchActive) return;
  fetchActive = true;
  $("#fetch-run").disabled = true;
  $("#fetch-status").textContent = "正在预检并并行拉取两个分片…";
  renderFetchResult(null);
  try {
    const payload = readFetchForm();
    if (!payload.version) throw new Error("请先选定本轮要拉的版本");
    const progress = setInterval(refreshFetchProgress, 300);
    fetchPoll = progress;
    const data = await postJson("/fetch", payload);
    stopFetchPolling();
    renderAll(data);
    renderFetchResult(data.result);
    $("#fetch-status").textContent = data.result.ok ? "分段下载完成，可下载整包" : "分段下载失败，已清理临时文件";
    fetchActive = false;
    $("#fetch-run").disabled = false;
  } catch (error) {
    stopFetchPolling();
    fetchActive = false;
    $("#fetch-run").disabled = false;
    $("#fetch-status").textContent = `分段下载失败：${error.message}`;
  }
});

$("#fetch-reset").addEventListener("click", async () => {
  if (fetchActive) return;
  try {
    await postJson("/fetch/reset");
    renderFetchResult(null);
    $("#fetch-status").textContent = "已清除本轮结果与暂存整包";
  } catch (error) {
    $("#fetch-status").textContent = `清除失败：${error.message}`;
  }
});

$("#fetch-download").addEventListener("click", () => {
  const url = $("#fetch-download").dataset.url;
  if (!url) return;
  window.location.assign(url);
});

renderAll(window.REHEARSAL.initialState);
renderAttempts(window.REHEARSAL.initialResult);
renderFetchResult(window.REHEARSAL.initialFetch);
if (window.REHEARSAL.initialFetch && window.REHEARSAL.initialFetch.ok) {
  $("#fetch-download").dataset.url =
    `/fetch/download?round=${window.REHEARSAL.initialFetch.round_id || ""}`;
}
