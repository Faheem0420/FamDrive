/* FamDrive frontend — vanilla JS, zero build tools. */
const state = {
  currentPath: "",
  activeTab: "files",
  vaultInitialized: false,
  vaultUnlocked: false,
};

const $ = (id) => document.getElementById(id);

function esc(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let val = bytes / 1024;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(1)} ${units[i]}`;
}

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 2800);
}

async function api(url, opts = {}) {
  const headers = { ...(opts.headers || {}), "X-FamDrive-CSRF": "1" };
  const res = await fetch(url, { ...opts, headers });
  if (res.status === 401 && !url.startsWith("/api/auth/") && !url.startsWith("/api/vault/")) {
    await boot();
    throw new Error("Session expired");
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    const err = new Error(data.detail || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

// --- Boot & Auth ---

async function boot() {
  const status = await api("/api/auth/status");
  state.vaultInitialized = status.vault_initialized;
  state.vaultUnlocked = status.vault_unlocked;

  if (!status.authenticated) {
    $("app-shell").classList.add("hidden");
    $("auth-screen").classList.remove("hidden");
    $("auth-error").classList.add("hidden");
    $("setup-panel").classList.toggle("hidden", status.setup_complete);
    $("login-panel").classList.toggle("hidden", !status.setup_complete);
    return;
  }

  $("auth-screen").classList.add("hidden");
  $("app-shell").classList.remove("hidden");

  const hashTab = window.location.hash.replace("#", "");
  const initialTab = ["files", "gallery", "drop", "shares", "vault"].includes(hashTab) ? hashTab : "files";
  await refreshCompressionStatus();
  switchTab(initialTab);
}

$("setup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = $("setup-pw").value;
  const pw2 = $("setup-pw2").value;
  if (pw !== pw2) {
    $("auth-error").textContent = "Passwords do not match.";
    $("auth-error").classList.remove("hidden");
    return;
  }
  try {
    await api("/api/auth/setup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: pw }),
    });
    $("setup-pw").value = "";
    $("setup-pw2").value = "";
    await boot();
  } catch (err) {
    $("auth-error").textContent = err.message;
    $("auth-error").classList.remove("hidden");
  }
});

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: $("login-pw").value }),
    });
    $("login-pw").value = "";
    await boot();
  } catch (err) {
    $("auth-error").textContent = err.message;
    $("auth-error").classList.remove("hidden");
  }
});

$("logout-btn").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" });
  clearRecoveryDom();
  pairQrLoaded = false;
  await boot();
});

$("logout-all-btn").addEventListener("click", async () => {
  if (!confirm("Sign out all paired phones and browsers everywhere?")) return;
  await api("/api/auth/logout-all", { method: "POST" });
  clearRecoveryDom();
  pairQrLoaded = false;
  showToast("Signed out all devices");
  await boot();
});

// --- Navigation ---

let pairQrLoaded = false;

function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tab);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("hidden", p.id !== `tab-${tab}`);
  });
  if (tab === "files") loadFiles(state.currentPath);
  if (tab === "gallery") loadGallery();
  if (tab === "drop") {
    refreshTunnelStatus().then(() => {
      if (!pairQrLoaded) loadPairQr();
    });
  }
  if (tab === "shares") loadShares();
  if (tab === "vault") loadVault();
}

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

function renderStorageStats(s) {
  if (!s) return;
  const total = Math.max(s.disk_total_bytes, 1);
  const diskUsedPct = Math.min(100, Math.round(((total - s.disk_free_bytes) / total) * 100));
  $("storage-label").textContent = `${fmtBytes(s.used_bytes)} in drive`;
  $("storage-bar").value = diskUsedPct;
  $("storage-sub").textContent = `${fmtBytes(s.disk_free_bytes)} free on SSD`;
  const savedEl = $("storage-saved");
  if (s.saved_bytes > 0) {
    savedEl.textContent = `Saved ${fmtBytes(s.saved_bytes)} compressed`;
    savedEl.classList.remove("hidden");
  } else {
    savedEl.classList.add("hidden");
  }
}

async function refreshStorage() {
  renderStorageStats(await api("/api/storage"));
}

async function refreshCompressionStatus() {
  const c = await api("/api/compression/status");
  $("compress-toggle").checked = c.enabled;
  $("compress-engine").textContent = c.engine;
  renderStorageStats(c.stats);
}

$("compress-toggle").addEventListener("change", async (e) => {
  const out = await api("/api/compression/toggle", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled: e.target.checked }),
  });
  showToast(`Lossless compression ${out.enabled ? "enabled" : "paused"}`);
});

$("btn-optimize-existing").addEventListener("click", async () => {
  const res = await api("/api/compression/optimize", { method: "POST" });
  showToast(
    res.compressed > 0
      ? `Compressed ${res.compressed} file(s), saved ${fmtBytes(res.saved_bytes)}`
      : "No extra savings found on existing files"
  );
  await refreshStorage();
  if (state.activeTab === "files") loadFiles(state.currentPath);
});

// --- Files & Resumable Uploads ---

function renderBreadcrumbs(path) {
  const parts = path ? path.split("/") : [];
  const crumbs = [`<span class="crumb ${parts.length === 0 ? "current" : ""}" data-path="">Home</span>`];
  let acc = "";
  parts.forEach((p, idx) => {
    acc = acc ? `${acc}/${p}` : p;
    const isLast = idx === parts.length - 1;
    crumbs.push(`<span>/</span><span class="crumb ${isLast ? "current" : ""}" data-path="${esc(acc)}">${esc(p)}</span>`);
  });
  $("breadcrumbs").innerHTML = crumbs.join(" ");
  $("breadcrumbs").querySelectorAll(".crumb").forEach((el) => {
    if (!el.classList.contains("current")) {
      el.addEventListener("click", () => loadFiles(el.dataset.path));
    }
  });
}

async function loadFiles(path = "") {
  state.currentPath = path;
  renderBreadcrumbs(path);
  const data = await api(`/api/files?path=${encodeURIComponent(path)}`);
  renderFileList(data.items);
}

function renderFileList(items) {
  const list = $("files-list");
  const empty = $("files-empty");
  list.innerHTML = "";
  empty.classList.toggle("hidden", items.length > 0);

  items.forEach((item) => {
    const row = document.createElement("div");
    row.className = "file-row";
    const badge = item.is_dir ? "DIR" : item.kind.slice(0, 3).toUpperCase();
    const meta = item.is_dir
      ? "Folder"
      : item.compressed
        ? `${fmtBytes(item.size)} (${fmtBytes(item.disk_size)} on SSD)`
        : fmtBytes(item.size);
    const compPill = item.compressed
      ? `<span class="pill green ml-xs">-${item.saved_pct}% ${esc(item.algo)}</span>`
      : "";
    row.innerHTML = `
      <div class="file-main">
        <span class="file-icon ${item.is_dir ? "folder" : ""}">${esc(badge)}</span>
        <div class="min-w-0">
          <div class="file-name">${esc(item.name)}${compPill}</div>
          <div class="muted tiny">${esc(meta)}</div>
        </div>
      </div>
      <div class="file-actions">
        ${item.is_dir ? `<button class="btn ghost small act-drop">Drop Link</button>` : `<button class="btn ghost small act-share">Share</button><a class="btn ghost small" href="/api/download?path=${encodeURIComponent(item.path)}" download>Download</a>`}
        <button class="btn ghost small act-rename">Rename</button>
        <button class="btn ghost small act-move">Move</button>
        <button class="btn danger small act-del">Delete</button>
      </div>
    `;

    row.querySelector(".file-main").addEventListener("click", () => {
      if (item.is_dir) loadFiles(item.path);
      else openPreview(item);
    });
    if (item.is_dir) {
      row.querySelector(".act-drop").addEventListener("click", () => openShareModal("drop", item.path, item.name));
    } else {
      row.querySelector(".act-share").addEventListener("click", () => openShareModal("download", item.path, item.name));
    }
    row.querySelector(".act-rename").addEventListener("click", async () => {
      const next = prompt("New name:", item.name);
      if (!next || next === item.name) return;
      try {
        await api("/api/files/rename", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: item.path, new_name: next }),
        });
        loadFiles(state.currentPath);
      } catch (err) {
        showToast(err.message);
      }
    });
    row.querySelector(".act-move").addEventListener("click", async () => {
      const dst = prompt("Move to folder path (leave blank for Home):", "");
      if (dst === null) return;
      try {
        await api("/api/files/move", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ src: item.path, dst_folder: dst.trim() }),
        });
        loadFiles(state.currentPath);
      } catch (err) {
        showToast(err.message);
      }
    });
    row.querySelector(".act-del").addEventListener("click", async () => {
      if (!confirm(`Delete "${item.name}"?`)) return;
      try {
        await api(`/api/files?path=${encodeURIComponent(item.path)}`, { method: "DELETE" });
        await refreshStorage();
        loadFiles(state.currentPath);
      } catch (err) {
        showToast(err.message);
      }
    });
    list.appendChild(row);
  });
}

let searchTimer = null;
$("search-input").addEventListener("input", () => {
  clearTimeout(searchTimer);
  const q = $("search-input").value.trim();
  searchTimer = setTimeout(async () => {
    if (state.activeTab !== "files") switchTab("files");
    if (!q) return loadFiles(state.currentPath);
    const data = await api(`/api/search?q=${encodeURIComponent(q)}`);
    $("breadcrumbs").innerHTML = `<span class="crumb current">Search: "${esc(q)}"</span>`;
    renderFileList(data.items);
  }, 220);
});

$("btn-new-folder").addEventListener("click", async () => {
  const name = prompt("Folder name:");
  if (!name) return;
  try {
    await api("/api/folders", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ parent: state.currentPath, name }),
    });
    loadFiles(state.currentPath);
  } catch (err) {
    showToast(err.message);
  }
});

$("btn-folder-drop").addEventListener("click", () => {
  openShareModal("drop", state.currentPath, state.currentPath || "Home Folder");
});

const uploadCtrl = {
  running: false,
  paused: false,
  cancelled: false,
  activeUploadId: null,
  abortController: null,
  resumeWaiter: null,
  queue: [],
};

function _waitUntilUnpaused() {
  if (!uploadCtrl.paused || uploadCtrl.cancelled) return Promise.resolve();
  return new Promise((resolve) => {
    uploadCtrl.resumeWaiter = resolve;
  });
}

$("btn-upload-pause").addEventListener("click", () => {
  if (!uploadCtrl.running) return;
  if (!uploadCtrl.paused) {
    uploadCtrl.paused = true;
    $("btn-upload-pause").textContent = "Resume";
    $("upload-status-text").textContent = "Paused — click Resume to continue";
    if (uploadCtrl.abortController) uploadCtrl.abortController.abort();
  } else {
    uploadCtrl.paused = false;
    $("btn-upload-pause").textContent = "Pause";
    if (uploadCtrl.resumeWaiter) {
      const fn = uploadCtrl.resumeWaiter;
      uploadCtrl.resumeWaiter = null;
      fn();
    }
  }
});

$("btn-upload-cancel").addEventListener("click", async () => {
  if (!uploadCtrl.running) return;
  uploadCtrl.cancelled = true;
  uploadCtrl.paused = false;
  uploadCtrl.queue.length = 0;
  if (uploadCtrl.abortController) uploadCtrl.abortController.abort();
  if (uploadCtrl.resumeWaiter) {
    const fn = uploadCtrl.resumeWaiter;
    uploadCtrl.resumeWaiter = null;
    fn();
  }
  const uid = uploadCtrl.activeUploadId;
  if (uid) {
    await api(`/api/upload/${encodeURIComponent(uid)}`, { method: "DELETE" }).catch(() => {});
  }
  showToast("Upload cancelled and temp chunks cleared");
});

async function uploadChunkWithRetry(uploadId, index, blob, attempts = 3) {
  for (let i = 0; i < attempts; i++) {
    await _waitUntilUnpaused();
    if (uploadCtrl.cancelled) throw new Error("Upload cancelled");

    uploadCtrl.abortController = new AbortController();
    let res;
    try {
      res = await fetch(`/api/upload/chunk/${uploadId}/${index}`, {
        method: "PUT",
        headers: { "X-FamDrive-CSRF": "1" },
        body: blob,
        signal: uploadCtrl.abortController.signal,
      });
    } catch (err) {
      if (err && err.name === "AbortError") {
        if (uploadCtrl.cancelled) throw new Error("Upload cancelled");
        if (uploadCtrl.paused) {
          i--;
          continue;
        }
      }
      if (i === attempts - 1) throw err;
      await new Promise((r) => setTimeout(r, 400 * (i + 1)));
      continue;
    }

    if (res.ok) return;
    if (res.status >= 400 && res.status < 500 && res.status !== 408 && res.status !== 429) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.detail || `Chunk ${index} rejected (${res.status})`);
    }
    await new Promise((r) => setTimeout(r, 400 * (i + 1)));
  }
  throw new Error(`Chunk ${index} failed after ${attempts} attempts`);
}

async function uploadFilesChunked(fileList, folder = state.currentPath) {
  const picked = Array.from(fileList || []);
  if (!picked.length) return;
  for (const f of picked) uploadCtrl.queue.push({ file: f, folder });
  if (uploadCtrl.running) {
    showToast(`Added ${picked.length} file(s) to upload queue`);
    return;
  }

  uploadCtrl.running = true;
  uploadCtrl.paused = false;
  uploadCtrl.cancelled = false;
  $("btn-upload-pause").textContent = "Pause";
  $("btn-upload-pause").classList.remove("hidden");
  $("btn-upload-cancel").classList.remove("hidden");
  const banner = $("upload-banner");
  banner.classList.remove("hidden");

  let uploadedCount = 0;
  try {
    while (uploadCtrl.queue.length > 0) {
      await _waitUntilUnpaused();
      if (uploadCtrl.cancelled) break;
      const { file, folder: targetFolder } = uploadCtrl.queue.shift();
      const totalRemaining = uploadCtrl.queue.length + 1;

      const init = await api("/api/upload/init", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ folder: targetFolder, filename: file.name, total_size: file.size }),
      });
      uploadCtrl.activeUploadId = init.upload_id;
      const doneSet = new Set(init.uploaded_chunks || []);
      const totalChunks = init.total_chunks;

      for (let idx = 0; idx < totalChunks; idx++) {
        await _waitUntilUnpaused();
        if (uploadCtrl.cancelled) break;
        if (!doneSet.has(idx)) {
          const start = idx * init.chunk_size;
          const end = Math.min(file.size, start + init.chunk_size);
          await uploadChunkWithRetry(init.upload_id, idx, file.slice(start, end));
        }
        const pct = totalChunks ? Math.round(((idx + 1) / totalChunks) * 100) : 100;
        if (!uploadCtrl.paused) {
          $("upload-status-text").textContent = `Uploading ${file.name} (${uploadedCount + 1}/${uploadedCount + totalRemaining})`;
        }
        $("upload-pct").textContent = `${pct}%`;
        $("upload-bar").value = pct;
      }

      if (uploadCtrl.cancelled) break;
      await api(`/api/upload/complete/${init.upload_id}`, { method: "POST" });
      uploadCtrl.activeUploadId = null;
      uploadedCount += 1;
    }

    if (!uploadCtrl.cancelled && uploadedCount > 0) {
      showToast(`Uploaded ${uploadedCount} file(s)!`);
    }
    await refreshStorage();
    if (state.activeTab === "files") loadFiles(state.currentPath);
    if (state.activeTab === "gallery") loadGallery();
  } catch (err) {
    if (!uploadCtrl.cancelled) showToast(err.message);
  } finally {
    uploadCtrl.running = false;
    uploadCtrl.paused = false;
    uploadCtrl.activeUploadId = null;
    uploadCtrl.abortController = null;
    uploadCtrl.resumeWaiter = null;
    setTimeout(() => {
      if (!uploadCtrl.running) banner.classList.add("hidden");
    }, uploadCtrl.cancelled ? 200 : 900);
  }
}

$("btn-upload").addEventListener("click", () => $("file-input").click());
$("file-input").addEventListener("change", (e) => {
  uploadFilesChunked(e.target.files, state.currentPath);
  e.target.value = "";
});

const dropZone = $("drop-zone");
dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("dragover");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("dragover");
  uploadFilesChunked(e.dataTransfer.files, state.currentPath);
});

// --- Preview Modal ---

async function openPreview(item) {
  $("preview-title").textContent = item.name;
  $("preview-download").href = `/api/download?path=${encodeURIComponent(item.path)}`;
  const body = $("preview-body");
  body.innerHTML = "";
  const url = `/api/file?path=${encodeURIComponent(item.path)}`;

  if (item.kind === "image") {
    body.innerHTML = `<img src="${url}" alt="${esc(item.name)}">`;
  } else if (item.kind === "video") {
    body.innerHTML = `<video src="${url}" controls autoplay playsinline></video>`;
  } else if (item.kind === "audio") {
    body.innerHTML = `<audio src="${url}" controls class="full-audio"></audio>`;
  } else if (item.kind === "pdf") {
    body.innerHTML = `<iframe src="${url}"></iframe>`;
  } else if (item.kind === "text" && item.size < 512 * 1024) {
    const txt = await fetch(url).then((r) => r.text());
    const pre = document.createElement("pre");
    pre.textContent = txt;
    body.appendChild(pre);
  } else {
    body.innerHTML = `<p class="muted">Preview not available for this file type. Click Download above.</p>`;
  }
  $("preview-modal").classList.remove("hidden");
}

$("preview-close").addEventListener("click", () => {
  $("preview-body").innerHTML = "";
  $("preview-modal").classList.add("hidden");
});

// --- Gallery ---

async function loadGallery() {
  const data = await api("/api/gallery");
  const grid = $("gallery-grid");
  const empty = $("gallery-empty");
  grid.innerHTML = "";
  empty.classList.toggle("hidden", data.items.length > 0);
  data.items.forEach((item) => {
    const tile = document.createElement("div");
    tile.className = "gallery-tile";
    if (item.kind === "image") {
      tile.innerHTML = `<img loading="lazy" src="/api/thumb?path=${encodeURIComponent(item.path)}" alt="${esc(item.name)}">`;
    } else {
      tile.innerHTML = `<div class="video-badge">VIDEO<br>${esc(item.name.slice(0, 18))}</div>`;
    }
    tile.addEventListener("click", () => openPreview(item));
    grid.appendChild(tile);
  });
}

$("btn-gallery-upload").addEventListener("click", () => $("quick-drop-input").click());

// --- Phone Drop, QR & Cloudflare Tunnel ---

let tunnelPollTimer = null;
let lastTunnelStatus = "stopped";

async function loadPairQr() {
  const data = await api("/api/auth/pair-token", { method: "POST" });
  pairQrLoaded = true;
  $("qr-container").innerHTML = data.qr_svg;
  const activeBase = data.url.replace(/\/pair\/[^/]+$/, "");
  $("lan-url-text").textContent = activeBase;
  const warnEl = $("lan-http-warn");
  if (data.lan_reachable === false && activeBase.startsWith("http://")) {
    warnEl.textContent =
      "Server started in local-only mode (127.0.0.1) — phone cannot reach Wi-Fi IP. Start Remote Tunnel or restart without --local-only.";
    warnEl.classList.remove("hidden");
  } else if (activeBase.startsWith("http://")) {
    warnEl.textContent =
      "Using plain HTTP on local Wi-Fi — only pair devices on trusted home Wi-Fi or start the Remote Tunnel for HTTPS.";
    warnEl.classList.remove("hidden");
  } else {
    warnEl.classList.add("hidden");
  }
}

async function refreshTunnelStatus() {
  const snap = await api("/api/tunnel/status");
  const pill = $("tunnel-pill");
  const btn = $("btn-tunnel-toggle");
  const urlBox = $("tunnel-url-box");
  const errEl = $("tunnel-error");

  errEl.classList.toggle("hidden", !snap.error);
  errEl.textContent = snap.error || "";

  if (snap.status === "running") {
    pill.textContent = "Live Over HTTPS";
    pill.className = "pill green";
    btn.textContent = "Stop Tunnel";
    btn.className = "btn danger";
    btn.disabled = false;
    urlBox.classList.remove("hidden");
    $("tunnel-url-input").value = snap.public_url || "";
    $("tunnel-open-link").href = snap.public_url || "#";
  } else if (snap.status === "downloading" || snap.status === "starting") {
    pill.textContent = snap.status === "downloading" ? "Downloading cloudflared..." : "Starting Bridge...";
    pill.className = "pill";
    btn.textContent = "Stop";
    btn.className = "btn secondary";
    btn.disabled = false;
    urlBox.classList.add("hidden");
  } else if (snap.status === "error") {
    pill.textContent = "Error";
    pill.className = "pill";
    btn.textContent = "Retry Remote Tunnel";
    btn.className = "btn primary";
    btn.disabled = false;
    urlBox.classList.add("hidden");
  } else {
    pill.textContent = "Local Wi-Fi Only";
    pill.className = "pill";
    btn.textContent = "Start Remote Tunnel";
    btn.className = "btn primary";
    btn.disabled = false;
    urlBox.classList.add("hidden");
  }

  const transitionedRunning = (snap.status === "running") !== (lastTunnelStatus === "running");
  if (transitionedRunning) {
    await loadPairQr();
  }
  lastTunnelStatus = snap.status;

  clearTimeout(tunnelPollTimer);
  if (snap.status === "downloading" || snap.status === "starting") {
    tunnelPollTimer = setTimeout(refreshTunnelStatus, 1000);
  }
}

$("btn-tunnel-toggle").addEventListener("click", async () => {
  try {
    const snap = await api("/api/tunnel/status");
    if (snap.status === "stopped" || snap.status === "error") {
      await api("/api/tunnel/start", { method: "POST" });
    } else {
      await api("/api/tunnel/stop", { method: "POST" });
      await loadPairQr();
    }
    await refreshTunnelStatus();
  } catch (err) {
    showToast(err.message);
  }
});

$("btn-tunnel-copy").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("tunnel-url-input").value).catch(() => {});
  showToast("HTTPS tunnel link copied!");
});

$("btn-refresh-qr").addEventListener("click", loadPairQr);
$("btn-quick-drop").addEventListener("click", () => $("quick-drop-input").click());
$("quick-drop-input").addEventListener("change", (e) => {
  uploadFilesChunked(e.target.files, state.currentPath);
  e.target.value = "";
});

// --- Share Links ---

function openShareModal(kind, targetPath, label) {
  $("share-kind").value = kind;
  $("share-target").value = targetPath;
  $("share-label").value = label || "";
  $("share-passcode").value = "";
  $("share-hours").value = "";
  $("share-burn").checked = false;
  $("share-max-uploads").value = "20";
  $("burn-row").classList.toggle("hidden", kind !== "download");
  $("drop-limit-row").classList.toggle("hidden", kind !== "drop");
  $("share-modal-title").textContent = kind === "drop" ? "Create Upload Drop Link" : "Create Download Share Link";
  $("share-created-box").classList.add("hidden");
  $("share-modal").classList.remove("hidden");
}

$("share-modal-close").addEventListener("click", () => $("share-modal").classList.add("hidden"));
$("btn-new-drop-link").addEventListener("click", () => openShareModal("drop", state.currentPath, state.currentPath || "Home Drop"));

$("share-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const kind = $("share-kind").value;
  const hrs = $("share-hours").value ? Number($("share-hours").value) : null;
  const burn = kind === "download" && $("share-burn").checked;
  const dropMax = $("share-max-uploads").value ? Number($("share-max-uploads").value) : 20;
  const payload = {
    kind,
    target_path: $("share-target").value,
    label: $("share-label").value,
    passcode: $("share-passcode").value || null,
    expires_hours: hrs,
    max_downloads: kind === "drop" ? dropMax : (burn ? 1 : null),
  };
  const created = await api("/api/shares", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  $("share-created-url").value = created.url;
  $("share-created-qr").innerHTML = created.qr_svg;
  $("share-created-box").classList.remove("hidden");
  loadShares();
});

$("share-copy-btn").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("share-created-url").value).catch(() => {});
  showToast("Link copied!");
});

async function loadShares() {
  const data = await api("/api/shares");
  const list = $("shares-list");
  const empty = $("shares-empty");
  list.innerHTML = "";
  empty.classList.toggle("hidden", data.shares.length > 0);
  data.shares.forEach((s) => {
    const row = document.createElement("div");
    row.className = "file-row";
    const status = s.expired ? "Expired" : s.exhausted ? "Burned" : "Active";
    const badge = s.kind === "drop" ? "Upload Drop" : (s.max_downloads === 1 ? "Burn-After-Read" : "Download");
    row.innerHTML = `
      <div>
        <div class="row-gap">
          <span class="pill">${esc(badge)}</span>
          <strong>${esc(s.label)}</strong>
          <span class="muted tiny">${esc(status)} • hits: ${s.download_count}${s.max_downloads ? "/" + s.max_downloads : ""}</span>
        </div>
        <div class="muted tiny">Target: /${esc(s.target_path)} ${s.has_passcode ? "• Passcode protected" : ""}</div>
      </div>
      <div class="row-gap">
        <button class="btn secondary small act-copy">Copy Link</button>
        <button class="btn danger small act-revoke">Revoke</button>
      </div>
    `;
    row.querySelector(".act-copy").addEventListener("click", async () => {
      const full = s.url || `${window.location.origin}/s/${s.id}`;
      await navigator.clipboard.writeText(full).catch(() => {});
      showToast("Link copied!");
    });
    row.querySelector(".act-revoke").addEventListener("click", async () => {
      await api(`/api/shares/${s.id}`, { method: "DELETE" });
      loadShares();
    });
    list.appendChild(row);
  });
}

// --- Locked Vault ---

function clearRecoveryDom() {
  $("recovery-key-text").textContent = "";
  $("recovery-qr-box").innerHTML = "";
}

async function loadVault() {
  clearRecoveryDom();
  const st = await api("/api/vault/status");
  state.vaultInitialized = st.initialized;
  state.vaultUnlocked = st.unlocked;

  $("vault-setup-card").classList.toggle("hidden", st.initialized);
  $("vault-recovery-card").classList.add("hidden");
  $("vault-locked-card").classList.toggle("hidden", !st.initialized || st.unlocked);
  $("vault-open-panel").classList.toggle("hidden", !st.unlocked);

  if (st.unlocked) {
    const data = await api("/api/vault/items");
    renderVaultItems(data.items);
  }
}

function renderVaultItems(items) {
  const list = $("vault-list");
  const empty = $("vault-empty");
  list.innerHTML = "";
  empty.classList.toggle("hidden", items.length > 0);
  items.forEach((item) => {
    const row = document.createElement("div");
    row.className = "file-row";
    const encId = encodeURIComponent(item.id);
    row.innerHTML = `
      <div class="file-main">
        <span class="file-icon">AES</span>
        <div>
          <div class="file-name">${esc(item.name)}</div>
          <div class="muted tiny">${fmtBytes(item.size)} • Encrypted on disk</div>
        </div>
      </div>
      <div class="file-actions">
        <a class="btn secondary small" href="/api/vault/download/${encId}">Decrypt &amp; Download</a>
        <button class="btn danger small act-vdel">Delete</button>
      </div>
    `;
    row.querySelector(".act-vdel").addEventListener("click", async () => {
      if (!confirm(`Permanently delete encrypted "${item.name}"?`)) return;
      await api(`/api/vault/items/${encId}`, { method: "DELETE" });
      loadVault();
    });
    list.appendChild(row);
  });
}

$("vault-setup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = $("vault-setup-pw").value;
  if (pw !== $("vault-setup-pw2").value) return showToast("Vault passphrases do not match");
  try {
    const out = await api("/api/vault/setup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passphrase: pw }),
    });
    $("vault-setup-pw").value = "";
    $("vault-setup-pw2").value = "";
    $("vault-setup-card").classList.add("hidden");
    $("recovery-key-text").textContent = out.recovery_key;
    $("recovery-qr-box").innerHTML = out.recovery_qr_svg;
    $("vault-recovery-card").classList.remove("hidden");
  } catch (err) {
    showToast(err.message);
  }
});

$("btn-print-recovery").addEventListener("click", () => window.print());
$("btn-recovery-done").addEventListener("click", () => {
  clearRecoveryDom();
  loadVault();
});

$("vault-unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/vault/unlock", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passphrase: $("vault-unlock-pw").value }),
    });
    $("vault-unlock-pw").value = "";
    loadVault();
  } catch (err) {
    showToast(err.message);
  }
});

$("vault-recover-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const out = await api("/api/vault/recover", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        recovery_key: $("vault-recover-key").value,
        new_passphrase: $("vault-recover-newpw").value,
      }),
    });
    $("vault-recover-key").value = "";
    $("vault-recover-newpw").value = "";
    if (out.recovery_key) {
      $("vault-locked-card").classList.add("hidden");
      $("recovery-key-text").textContent = out.recovery_key;
      $("recovery-qr-box").innerHTML = out.recovery_qr_svg;
      $("vault-recovery-card").classList.remove("hidden");
      showToast("Passphrase reset! Save your new rotated Emergency Key.");
    } else {
      showToast("Vault passphrase reset & unlocked!");
      loadVault();
    }
  } catch (err) {
    showToast(err.message);
  }
});

$("btn-vault-lock").addEventListener("click", async () => {
  await api("/api/vault/lock", { method: "POST" });
  loadVault();
});

$("btn-vault-upload").addEventListener("click", () => $("vault-file-input").click());
$("vault-file-input").addEventListener("change", async (e) => {
  const picked = Array.from(e.target.files || []);
  e.target.value = "";
  if (!picked.length) return;
  const banner = $("upload-banner");
  $("btn-upload-pause").classList.add("hidden");
  $("btn-upload-cancel").classList.add("hidden");
  banner.classList.remove("hidden");
  try {
    for (let i = 0; i < picked.length; i++) {
      const file = picked[i];
      $("upload-status-text").textContent = `Encrypting ${file.name} (${i + 1}/${picked.length})...`;
      $("upload-pct").textContent = "";
      $("upload-bar").value = Math.round((i / picked.length) * 100);
      const fd = new FormData();
      fd.append("file", file);
      await api("/api/vault/upload", { method: "POST", body: fd });
      $("upload-bar").value = Math.round(((i + 1) / picked.length) * 100);
    }
    showToast(`Encrypted ${picked.length} file(s) into Vault`);
    loadVault();
  } catch (err) {
    showToast(err.message + (err.status === 413 ? " (100 MB per-file Vault limit)" : ""));
  } finally {
    setTimeout(() => banner.classList.add("hidden"), 600);
  }
});

boot();
