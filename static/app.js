/* FamCloud frontend — vanilla JS, strict-CSP safe, zero build tools. */
const state = {
  currentPath: "",
  activeTab: "files",
  viewMode: "list",
  inspectorDismissed: false,
  selectedPath: null,
  lastItems: [],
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

function fmtDate(epochSec) {
  if (!epochSec) return "-";
  try {
    return new Date(epochSec * 1000).toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch (_err) {
    return "-";
  }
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

// --- Theme (Light / Dark) & Password Toggles ---

function applyTheme(theme) {
  const mode = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", mode);
  try {
    localStorage.setItem("famcloud-theme", mode);
  } catch (_err) {
    /* ignore storage disabled */
  }
  const isDark = mode === "dark";
  const themeLabel = isDark ? "Switch to light theme" : "Switch to dark theme";
  const deskBtn = $("btn-theme-desktop");
  const mobBtn = $("btn-theme-mobile");
  const deskIcon = $("theme-desktop-icon");
  const mobIcon = $("theme-mobile-icon");
  if (deskBtn) deskBtn.setAttribute("aria-label", themeLabel);
  if (mobBtn) mobBtn.setAttribute("aria-label", themeLabel);
  if (deskIcon) deskIcon.innerHTML = `<use href="#${isDark ? "ic-sun" : "ic-moon"}"/>`;
  if (mobIcon) mobIcon.innerHTML = `<use href="#${isDark ? "ic-sun" : "ic-moon"}"/>`;
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme");
  applyTheme(current === "dark" ? "light" : "dark");
}

(function initSavedTheme() {
  let saved = "light";
  try {
    saved = localStorage.getItem("famcloud-theme") || "light";
  } catch (_err) {
    saved = "light";
  }
  applyTheme(saved);
})();

$("btn-theme-desktop").addEventListener("click", toggleTheme);
$("btn-theme-mobile").addEventListener("click", toggleTheme);

function bindPasswordEye(btnId, inputId) {
  const btn = $(btnId);
  const inp = $(inputId);
  if (!btn || !inp) return;
  btn.addEventListener("click", () => {
    const show = inp.type === "password";
    inp.type = show ? "text" : "password";
    const useEl = btn.querySelector("use");
    if (useEl) useEl.setAttribute("href", show ? "#ic-eye-off" : "#ic-eye");
  });
}

bindPasswordEye("toggle-login-pw", "login-pw");
bindPasswordEye("toggle-vault-pw", "vault-unlock-pw");

// --- Folded-Corner Document Vector Badges ---

function fileBadgeMeta(item) {
  if (item.is_dir) return { label: "DIR", fill: "#EEF3FF", stroke: "#1E4ED8", tag: "#1E4ED8" };
  const dotIdx = item.name.lastIndexOf(".");
  const ext = dotIdx > 0 ? item.name.slice(dotIdx + 1, dotIdx + 5).toUpperCase() : "";
  if (item.kind === "pdf") return { label: "PDF", fill: "#FEF2F2", stroke: "#DC2626", tag: "#DC2626" };
  if (item.kind === "image") return { label: ext || "IMG", fill: "#EEF3FF", stroke: "#1E4ED8", tag: "#1E4ED8" };
  if (item.kind === "video") return { label: ext || "VID", fill: "#F1F2F4", stroke: "#111318", tag: "#111318" };
  if (item.kind === "audio") return { label: ext || "AUD", fill: "#FFFBEB", stroke: "#B45309", tag: "#B45309" };
  if (item.kind === "text") return { label: ext || "TXT", fill: "#F0FDF4", stroke: "#15803D", tag: "#15803D" };
  return { label: ext || "FILE", fill: "#F1F2F4", stroke: "#525866", tag: "#525866" };
}

function fileTypeSvg(item) {
  const t = fileBadgeMeta(item);
  return `<svg viewBox="0 0 36 42" class="file-doc-svg" aria-hidden="true">
    <path d="M5 1h17l9 9v27a4 4 0 0 1-4 4H5a4 4 0 0 1-4-4V5a4 4 0 0 1 4-4Z" fill="${t.fill}" stroke="${t.stroke}" stroke-opacity="0.28" stroke-width="1.2"/>
    <path d="M22 1v7a2 2 0 0 0 2 2h7" fill="none" stroke="${t.stroke}" stroke-opacity="0.32" stroke-width="1.2"/>
    <rect x="4" y="22" width="24" height="12" rx="3" fill="${t.tag}"/>
    <text x="16" y="30.5" text-anchor="middle" fill="#FFFFFF" font-family="JetBrains Mono, monospace" font-size="7" font-weight="600">${esc(t.label)}</text>
  </svg>`;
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
  refreshTunnelStatus().catch(() => {});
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

async function handleLogout() {
  closeMobileDrawer();
  await api("/api/auth/logout", { method: "POST" });
  clearRecoveryDom();
  pairQrLoaded = false;
  await boot();
}

async function handleLogoutAll() {
  if (!confirm("Sign out all paired phones and browsers everywhere?")) return;
  closeMobileDrawer();
  await api("/api/auth/logout-all", { method: "POST" });
  clearRecoveryDom();
  pairQrLoaded = false;
  showToast("Signed out all devices");
  await boot();
}

$("logout-btn").addEventListener("click", handleLogout);
$("logout-all-btn").addEventListener("click", handleLogoutAll);
$("mob-logout-btn").addEventListener("click", handleLogout);
$("mob-logout-all-btn").addEventListener("click", handleLogoutAll);

// --- Navigation & Mobile Drawer ---

let pairQrLoaded = false;

function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tab);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("hidden", p.id !== `tab-${tab}`);
  });
  if (tab !== "vault" && window.FamCloudVaultFX) {
    window.FamCloudVaultFX.stop();
  }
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

function closeMobileDrawer() {
  $("mobile-drawer").classList.add("hidden");
}

$("btn-mobile-menu").addEventListener("click", () => $("mobile-drawer").classList.remove("hidden"));
$("drawer-close-btn").addEventListener("click", closeMobileDrawer);
$("mobile-drawer").addEventListener("click", (e) => {
  if (e.target === $("mobile-drawer")) closeMobileDrawer();
});

$("mob-btn-new-folder").addEventListener("click", () => {
  closeMobileDrawer();
  $("btn-new-folder").click();
});

// --- Storage Telemetry Radial Gauge & Compression ---

function renderStorageStats(s) {
  if (!s) return;
  const total = Math.max(s.disk_total_bytes || 0, 1);
  const usedBytes = Math.max(s.used_bytes || 0, 0);
  const freeBytes = Math.max(s.disk_free_bytes || 0, 0);
  const cloudCapacity = Math.max(usedBytes + freeBytes, 1);
  const cloudPctRaw = (usedBytes / cloudCapacity) * 100;
  const circ = 402.12; // 2 * pi * 64
  const arcLen = usedBytes > 0 ? Math.min(1, Math.max(0.02, cloudPctRaw / 100)) * circ : 0;
  const offset = Math.max(0, circ - arcLen);

  $("storage-ring-arc").setAttribute("stroke-dashoffset", offset.toFixed(2));
  if (cloudPctRaw >= 6) {
    const tipDash = 22;
    const tipStart = Math.max(0, arcLen - tipDash);
    $("storage-ring-tip").setAttribute("stroke-dasharray", `${tipDash} ${Math.ceil(circ + 1)}`);
    $("storage-ring-tip").setAttribute("stroke-dashoffset", (-tipStart).toFixed(2));
  } else {
    $("storage-ring-tip").setAttribute("stroke-dasharray", "0 403");
  }

  let pctText = "0%";
  if (usedBytes > 0) {
    pctText = cloudPctRaw < 1 ? "<1%" : `${Math.min(100, Math.round(cloudPctRaw))}%`;
  }
  $("storage-pct").textContent = pctText;
  $("storage-used-gb").textContent = `${fmtBytes(usedBytes)} used`;
  $("storage-total-gb").textContent = `of ${fmtBytes(cloudCapacity)}`;
  $("storage-meta-sub").textContent =
    s.compressed_files > 0
      ? `${fmtBytes(freeBytes)} free on this computer (${s.compressed_files} file${s.compressed_files === 1 ? "" : "s"} shrunk)`
      : `${fmtBytes(freeBytes)} free on this computer (${fmtBytes(total)} drive)`;

  const savedPill = $("storage-saved-pill");
  if (s.saved_bytes > 0) {
    savedPill.textContent = `${fmtBytes(s.saved_bytes)} freed`;
    savedPill.classList.remove("hidden");
  } else {
    savedPill.classList.add("hidden");
  }

  const cats = s.categories || { video: 0, image: 0, docs: 0, other: 0 };
  $("cat-video").textContent = fmtBytes(cats.video || 0);
  $("cat-image").textContent = fmtBytes(cats.image || 0);
  $("cat-docs").textContent = fmtBytes(cats.docs || 0);
  $("cat-other").textContent = fmtBytes(cats.other || 0);
}

async function refreshStorage() {
  renderStorageStats(await api("/api/storage"));
}

async function refreshCompressionStatus() {
  const c = await api("/api/compression/status");
  $("compress-toggle").checked = c.enabled;
  $("mob-compress-toggle").checked = c.enabled;
  $("compress-engine").textContent = c.engine;
  renderStorageStats(c.stats);
}

async function handleCompressionToggle(enabled) {
  $("compress-toggle").checked = enabled;
  $("mob-compress-toggle").checked = enabled;
  const out = await api("/api/compression/toggle", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
  showToast(`Space Saver ${out.enabled ? "turned on" : "turned off"}`);
}

async function handleOptimizeExisting() {
  const res = await api("/api/compression/optimize", { method: "POST" });
  showToast(
    res.compressed > 0
      ? `Freed up ${fmtBytes(res.saved_bytes)} across ${res.compressed} file(s)`
      : "Your files are already as compact as possible"
  );
  await refreshStorage();
  if (state.activeTab === "files") loadFiles(state.currentPath);
}

$("compress-toggle").addEventListener("change", (e) => handleCompressionToggle(e.target.checked));
$("mob-compress-toggle").addEventListener("change", (e) => handleCompressionToggle(e.target.checked));
$("btn-optimize-existing").addEventListener("click", handleOptimizeExisting);
$("mob-btn-optimize").addEventListener("click", async () => {
  closeMobileDrawer();
  await handleOptimizeExisting();
});

// --- Files, Folder Cards, Details Inspector & Mobile Bottom Sheet ---

function renderBreadcrumbs(path) {
  const parts = path ? path.split("/") : [];
  const crumbs = [`<span class="crumb ${parts.length === 0 ? "current" : ""}" data-path="">My Cloud</span>`];
  let acc = "";
  parts.forEach((p, idx) => {
    acc = acc ? `${acc}/${p}` : p;
    const isLast = idx === parts.length - 1;
    crumbs.push(`<span class="subtle-text">/</span><span class="crumb ${isLast ? "current" : ""}" data-path="${esc(acc)}">${esc(p)}</span>`);
  });
  $("breadcrumbs").innerHTML = crumbs.join(" ");
  $("breadcrumbs").querySelectorAll(".crumb").forEach((el) => {
    if (!el.classList.contains("current")) {
      el.addEventListener("click", () => loadFiles(el.dataset.path));
    }
  });
}

async function renameItemPrompt(item) {
  const next = prompt("New name:", item.name);
  if (!next || next === item.name) return;
  try {
    await api("/api/files/rename", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: item.path, new_name: next }),
    });
    if (state.selectedPath === item.path) state.selectedPath = null;
    loadFiles(state.currentPath);
  } catch (err) {
    showToast(err.message);
  }
}

async function moveItemPrompt(item) {
  const dst = prompt("Move to folder path (leave blank for Home):", "");
  if (dst === null) return;
  try {
    await api("/api/files/move", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ src: item.path, dst_folder: dst.trim() }),
    });
    if (state.selectedPath === item.path) state.selectedPath = null;
    loadFiles(state.currentPath);
  } catch (err) {
    showToast(err.message);
  }
}

async function deleteItemConfirm(item) {
  if (!confirm(`Delete "${item.name}"?`)) return;
  try {
    await api(`/api/files?path=${encodeURIComponent(item.path)}`, { method: "DELETE" });
    if (state.selectedPath === item.path) {
      state.selectedPath = null;
      $("details-inspector").classList.add("hidden");
    }
    await refreshStorage();
    loadFiles(state.currentPath);
  } catch (err) {
    showToast(err.message);
  }
}

function populateInspector(item) {
  state.selectedPath = item.path;
  if (state.inspectorDismissed) {
    $("btn-show-inspector").classList.remove("hidden");
    return;
  }

  const box = $("insp-preview-box");
  if (item.kind === "image") {
    box.innerHTML = `<img src="/api/thumb?path=${encodeURIComponent(item.path)}" alt="${esc(item.name)}">`;
  } else {
    box.innerHTML = fileTypeSvg(item);
  }

  const kindNames = {
    image: "Photo",
    video: "Video",
    audio: "Audio",
    pdf: "PDF Document",
    text: "Text File",
    other: "File",
  };
  const friendlyKind = kindNames[item.kind] || "File";
  $("insp-name").textContent = item.name;
  $("insp-kind").textContent = item.compressed
    ? `${friendlyKind} • Space Saver`
    : friendlyKind;
  $("insp-orig").textContent = fmtBytes(item.size);
  $("insp-disk").textContent = fmtBytes(item.disk_size);
  $("insp-saved").textContent = item.compressed ? `-${item.saved_pct}% (${fmtBytes(item.saved_bytes)})` : "0%";
  $("insp-mime").textContent = friendlyKind;
  $("insp-date").textContent = fmtDate(item.mtime);
  $("insp-path").textContent = `/${item.path}`;

  const actWrap = $("insp-actions");
  actWrap.innerHTML = `
    <button type="button" id="insp-act-preview" class="btn primary small">Preview</button>
    <a class="btn ghost small" href="/api/download?path=${encodeURIComponent(item.path)}" download>Download</a>
    <button type="button" id="insp-act-share" class="btn ghost small">Share</button>
    <button type="button" id="insp-act-rename" class="btn ghost small">Rename</button>
    <button type="button" id="insp-act-move" class="btn ghost small">Move</button>
    <button type="button" id="insp-act-delete" class="btn danger small">Delete</button>
  `;
  $("insp-act-preview").addEventListener("click", () => openPreview(item));
  $("insp-act-share").addEventListener("click", () => openShareModal("download", item.path, item.name));
  $("insp-act-rename").addEventListener("click", () => renameItemPrompt(item));
  $("insp-act-move").addEventListener("click", () => moveItemPrompt(item));
  $("insp-act-delete").addEventListener("click", () => deleteItemConfirm(item));

  $("details-inspector").classList.remove("hidden");
  $("btn-show-inspector").classList.add("hidden");
}

function openMobileSheet(item) {
  $("sheet-file-name").textContent = item.name;
  $("sheet-file-meta").textContent = item.is_dir
    ? `Folder • ${item.child_count || 0} item(s)`
    : item.compressed
      ? `${fmtBytes(item.disk_size)} stored (${item.saved_pct}% smaller)`
      : `${fmtBytes(item.size)} • ${fmtDate(item.mtime)}`;

  const acts = $("sheet-actions");
  if (item.is_dir) {
    acts.innerHTML = `
      <button type="button" id="sh-open" class="btn primary small">Open Folder</button>
      <button type="button" id="sh-drop" class="btn ghost small">Drop Link</button>
      <button type="button" id="sh-rename" class="btn ghost small">Rename</button>
      <button type="button" id="sh-move" class="btn ghost small">Move</button>
      <button type="button" id="sh-del" class="btn danger small">Delete</button>
    `;
    $("sh-open").addEventListener("click", () => {
      closeMobileSheet();
      loadFiles(item.path);
    });
    $("sh-drop").addEventListener("click", () => {
      closeMobileSheet();
      openShareModal("drop", item.path, item.name);
    });
  } else {
    acts.innerHTML = `
      <a class="btn primary small" href="/api/download?path=${encodeURIComponent(item.path)}" download>Download</a>
      <button type="button" id="sh-preview" class="btn ghost small">Preview</button>
      <button type="button" id="sh-share" class="btn ghost small">Share</button>
      <button type="button" id="sh-rename" class="btn ghost small">Rename</button>
      <button type="button" id="sh-move" class="btn ghost small">Move</button>
      <button type="button" id="sh-del" class="btn danger small">Delete</button>
    `;
    $("sh-preview").addEventListener("click", () => {
      closeMobileSheet();
      openPreview(item);
    });
    $("sh-share").addEventListener("click", () => {
      closeMobileSheet();
      openShareModal("download", item.path, item.name);
    });
  }
  $("sh-rename").addEventListener("click", () => {
    closeMobileSheet();
    renameItemPrompt(item);
  });
  $("sh-move").addEventListener("click", () => {
    closeMobileSheet();
    moveItemPrompt(item);
  });
  $("sh-del").addEventListener("click", () => {
    closeMobileSheet();
    deleteItemConfirm(item);
  });
  $("mobile-sheet").classList.remove("hidden");
}

function closeMobileSheet() {
  $("mobile-sheet").classList.add("hidden");
}

$("sheet-close-btn").addEventListener("click", closeMobileSheet);
$("mobile-sheet").addEventListener("click", (e) => {
  if (e.target === $("mobile-sheet")) closeMobileSheet();
});

$("btn-close-inspector").addEventListener("click", () => {
  state.inspectorDismissed = true;
  $("details-inspector").classList.add("hidden");
  if (state.selectedPath) $("btn-show-inspector").classList.remove("hidden");
});

$("btn-show-inspector").addEventListener("click", () => {
  state.inspectorDismissed = false;
  const sel = state.lastItems.find((i) => !i.is_dir && i.path === state.selectedPath);
  if (sel) populateInspector(sel);
});

$("btn-view-list").addEventListener("click", () => {
  state.viewMode = "list";
  $("btn-view-list").classList.add("active");
  $("btn-view-grid").classList.remove("active");
  renderFileList(state.lastItems);
});

$("btn-view-grid").addEventListener("click", () => {
  state.viewMode = "grid";
  $("btn-view-grid").classList.add("active");
  $("btn-view-list").classList.remove("active");
  renderFileList(state.lastItems);
});

async function loadFiles(path = "") {
  state.currentPath = path;
  renderBreadcrumbs(path);
  const data = await api(`/api/files?path=${encodeURIComponent(path)}`);
  renderFileList(data.items);
}

function renderFileList(items) {
  state.lastItems = items || [];
  const foldersSection = $("folders-section");
  const foldersGrid = $("folders-grid");
  const filesLabel = $("files-section-label");
  const list = $("files-list");
  const empty = $("files-empty");

  foldersGrid.innerHTML = "";
  list.innerHTML = "";
  list.classList.toggle("grid-mode", state.viewMode === "grid");

  const dirs = state.lastItems.filter((item) => item.is_dir);
  const regularFiles = state.lastItems.filter((item) => !item.is_dir);

  foldersSection.classList.toggle("hidden", dirs.length === 0);
  filesLabel.classList.toggle("hidden", dirs.length === 0 || regularFiles.length === 0);
  empty.classList.toggle("hidden", state.lastItems.length > 0);

  dirs.forEach((dir, idx) => {
    const card = document.createElement("div");
    card.className = `folder-card${idx === 0 ? " selected" : ""}`;
    const count = typeof dir.child_count === "number" ? dir.child_count : 0;
    card.innerHTML = `
      <div class="folder-card-top">
        <span class="folder-emblem">
          <svg class="icon"><use href="#ic-folder-solid"/></svg>
        </span>
        <button type="button" class="btn ghost icon-only act-folder-more" aria-label="Folder actions">
          <svg class="icon icon-sm"><use href="#ic-more"/></svg>
        </button>
      </div>
      <div>
        <div class="folder-card-name">${esc(dir.name)}</div>
        <div class="muted tiny mono mt-xs">${count} ${count === 1 ? "item" : "items"}</div>
      </div>
    `;
    card.addEventListener("click", (e) => {
      if (e.target.closest(".act-folder-more")) return;
      loadFiles(dir.path);
    });
    card.querySelector(".act-folder-more").addEventListener("click", (e) => {
      e.stopPropagation();
      openMobileSheet(dir);
    });
    foldersGrid.appendChild(card);
  });

  regularFiles.forEach((item) => {
    const row = document.createElement("div");
    const isSelected = item.path === state.selectedPath;
    row.className = `file-row${isSelected ? " selected" : ""}`;
    const meta = item.compressed
      ? `${fmtBytes(item.disk_size)} stored (from ${fmtBytes(item.size)})`
      : fmtBytes(item.size);
    const compPill = item.compressed
      ? `<span class="pill green ml-xs">-${item.saved_pct}% smaller</span>`
      : "";
    row.innerHTML = `
      <div class="file-main">
        ${fileTypeSvg(item)}
        <div class="min-w-0">
          <div class="file-name">${esc(item.name)}${compPill}</div>
          <div class="muted tiny mono">${esc(meta)} • ${esc(fmtDate(item.mtime))}</div>
        </div>
      </div>
      <div class="file-actions">
        <button class="btn ghost small act-share" type="button">Share</button>
        <a class="btn ghost small" href="/api/download?path=${encodeURIComponent(item.path)}" download>Download</a>
        <button class="btn ghost small act-rename" type="button">Rename</button>
        <button class="btn ghost small act-move" type="button">Move</button>
        <button class="btn danger small act-del" type="button">Delete</button>
      </div>
      <button class="file-more-mobile" type="button" aria-label="File actions">
        <svg class="icon"><use href="#ic-more"/></svg>
      </button>
    `;

    row.querySelector(".file-main").addEventListener("click", () => {
      if (window.matchMedia("(max-width: 1024px)").matches) {
        openPreview(item);
      } else {
        document.querySelectorAll(".file-row.selected").forEach((el) => el.classList.remove("selected"));
        row.classList.add("selected");
        populateInspector(item);
      }
    });
    row.querySelector(".file-main").addEventListener("dblclick", () => openPreview(item));
    row.querySelector(".file-more-mobile").addEventListener("click", (e) => {
      e.stopPropagation();
      openMobileSheet(item);
    });
    row.querySelector(".act-share").addEventListener("click", () => openShareModal("download", item.path, item.name));
    row.querySelector(".act-rename").addEventListener("click", () => renameItemPrompt(item));
    row.querySelector(".act-move").addEventListener("click", () => moveItemPrompt(item));
    row.querySelector(".act-del").addEventListener("click", () => deleteItemConfirm(item));
    list.appendChild(row);
  });

  if (regularFiles.length > 0 && !window.matchMedia("(max-width: 1024px)").matches) {
    const selected = regularFiles.find((f) => f.path === state.selectedPath) || regularFiles[0];
    if (selected) populateInspector(selected);
  } else if (regularFiles.length === 0) {
    $("details-inspector").classList.add("hidden");
    $("btn-show-inspector").classList.add("hidden");
  }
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

// --- Resumable Chunked Uploads (Pause / Resume / Cancel) ---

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
    $("upload-status-text").textContent = "Paused. Click Resume to continue.";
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
  showToast("Upload cancelled");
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
      showToast(`Uploaded ${uploadedCount} file(s)`);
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
    body.innerHTML = `<p class="muted small">Preview not available for this file type. Click Download above.</p>`;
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
      tile.innerHTML = `<div class="video-badge"><svg class="icon icon-sm"><use href="#ic-video"/></svg><div>${esc(item.name.slice(0, 18))}</div></div>`;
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
  const warnTxt = $("lan-http-warn-text");
  if (data.lan_reachable === false && activeBase.startsWith("http://")) {
    if (warnTxt) {
      warnTxt.textContent =
        "Local-only mode is on, so phones on Wi-Fi can't connect yet. Turn on Remote Access to pair your phone.";
    }
    warnEl.classList.remove("hidden");
  } else if (activeBase.startsWith("http://")) {
    if (warnTxt) {
      warnTxt.textContent =
        "Phone not loading on Wi-Fi? Your firewall or router may block local links. Turn on Remote Access to pair right away.";
    }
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
  const topDot = $("topbar-tunnel-dot");
  const topTxt = $("topbar-tunnel-text");
  const mobTxt = $("mob-tunnel-status");
  const qrRemoteBtn = $("btn-qr-remote");

  errEl.classList.toggle("hidden", !snap.error);
  errEl.textContent = snap.error || "";

  if (snap.status === "running") {
    pill.textContent = "Connected";
    pill.className = "pill green";
    topDot.classList.add("live");
    topTxt.textContent = "Remote On";
    mobTxt.textContent = "Connected away from home";
    btn.textContent = "Turn Off Remote Access";
    btn.className = "btn danger pill-btn";
    btn.disabled = false;
    urlBox.classList.remove("hidden");
    $("tunnel-url-input").value = snap.public_url || "";
    $("tunnel-open-link").href = snap.public_url || "#";
  } else if (snap.status === "downloading" || snap.status === "starting") {
    pill.textContent = snap.status === "downloading" ? "Setting up Remote Access..." : "Connecting...";
    pill.className = "pill";
    topDot.classList.remove("live");
    topTxt.textContent = "Connecting...";
    mobTxt.textContent = pill.textContent;
    btn.textContent = "Stop";
    btn.className = "btn secondary pill-btn";
    btn.disabled = false;
    if (qrRemoteBtn) {
      qrRemoteBtn.textContent = "Connecting...";
      qrRemoteBtn.disabled = true;
    }
    urlBox.classList.add("hidden");
  } else if (snap.status === "error") {
    pill.textContent = "Couldn't Connect";
    pill.className = "pill";
    topDot.classList.remove("live");
    topTxt.textContent = "Remote Error";
    mobTxt.textContent = "Couldn't connect";
    btn.textContent = "Try Again";
    btn.className = "btn primary pill-btn";
    btn.disabled = false;
    if (qrRemoteBtn) {
      qrRemoteBtn.textContent = "Turn On Remote Access";
      qrRemoteBtn.disabled = false;
    }
    urlBox.classList.add("hidden");
  } else {
    pill.textContent = "Home Wi-Fi Only";
    pill.className = "pill";
    topDot.classList.remove("live");
    topTxt.textContent = "Home Wi-Fi";
    mobTxt.textContent = "Home Wi-Fi Only";
    btn.textContent = "Turn On Remote Access";
    btn.className = "btn primary pill-btn";
    btn.disabled = false;
    if (qrRemoteBtn) {
      qrRemoteBtn.textContent = "Turn On Remote Access";
      qrRemoteBtn.disabled = false;
    }
    urlBox.classList.add("hidden");
  }

  const transitionedRunning = (snap.status === "running") !== (lastTunnelStatus === "running");
  if (transitionedRunning && (state.activeTab === "drop" || pairQrLoaded)) {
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

$("btn-qr-remote").addEventListener("click", () => {
  showToast("Turning on Remote Access... QR will update automatically");
  $("btn-tunnel-toggle").click();
});

$("btn-tunnel-copy").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("tunnel-url-input").value).catch(() => {});
  showToast("Remote link copied");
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
  showToast("Link copied");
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
    const status = s.expired ? "Expired" : s.exhausted ? "Used" : "Active";
    const badge = s.kind === "drop" ? "Upload Drop" : (s.max_downloads === 1 ? "One-Time Link" : "Download");
    row.innerHTML = `
      <div class="min-w-0">
        <div class="row-gap">
          <span class="pill">${esc(badge)}</span>
          <strong>${esc(s.label)}</strong>
          <span class="muted tiny mono">${esc(status)} • Used: ${s.download_count}${s.max_downloads ? "/" + s.max_downloads : ""}</span>
        </div>
        <div class="muted tiny mono mt-xs">Target: /${esc(s.target_path)} ${s.has_passcode ? "• Passcode protected" : ""}</div>
      </div>
      <div class="row-gap">
        <button class="btn secondary small act-copy" type="button">Copy Link</button>
        <button class="btn danger small act-revoke" type="button">Revoke</button>
      </div>
    `;
    row.querySelector(".act-copy").addEventListener("click", async () => {
      const full = s.url || `${window.location.origin}/s/${s.id}`;
      await navigator.clipboard.writeText(full).catch(() => {});
      showToast("Link copied");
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

  if (window.FamCloudVaultFX) {
    if (st.initialized && !st.unlocked && state.activeTab === "vault") {
      $("vault-ring-status").textContent = "LOCKED";
      window.FamCloudVaultFX.setEnergy(0.2);
      window.FamCloudVaultFX.start();
    } else {
      window.FamCloudVaultFX.stop();
    }
  }

  if (st.unlocked) {
    const data = await api("/api/vault/items");
    renderVaultItems(data.items);
  }
}

if ($("vault-unlock-pw")) {
  $("vault-unlock-pw").addEventListener("input", () => {
    const len = $("vault-unlock-pw").value.length;
    $("vault-ring-status").textContent = len > 0 ? "UNLOCKING..." : "LOCKED";
    if (window.FamCloudVaultFX) {
      window.FamCloudVaultFX.setEnergy(0.2 + len * 0.08);
    }
  });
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
    const svgItem = { is_dir: false, name: item.name, kind: "other" };
    row.innerHTML = `
      <div class="file-main">
        ${fileTypeSvg(svgItem)}
        <div class="min-w-0">
          <div class="file-name">${esc(item.name)}</div>
          <div class="muted tiny mono">${fmtBytes(item.size)} • Protected file</div>
        </div>
      </div>
      <div class="row-gap">
        <a class="btn secondary small" href="/api/vault/download/${encId}">Download</a>
        <button class="btn danger small act-vdel" type="button">Delete</button>
      </div>
    `;
    row.querySelector(".act-vdel").addEventListener("click", async () => {
      if (!confirm(`Permanently delete "${item.name}" from Vault?`)) return;
      await api(`/api/vault/items/${encId}`, { method: "DELETE" });
      loadVault();
    });
    list.appendChild(row);
  });
}

$("vault-setup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = $("vault-setup-pw").value;
  if (pw !== $("vault-setup-pw2").value) return showToast("Vault passwords do not match");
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
    if (window.FamCloudVaultFX) window.FamCloudVaultFX.flashError();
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
      showToast("Password reset. Save your new Recovery Key.");
    } else {
      showToast("Vault password reset & unlocked");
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
      $("upload-status-text").textContent = `Adding ${file.name} to Vault (${i + 1}/${picked.length})...`;
      $("upload-pct").textContent = "";
      $("upload-bar").value = Math.round((i / picked.length) * 100);
      const fd = new FormData();
      fd.append("file", file);
      await api("/api/vault/upload", { method: "POST", body: fd });
      $("upload-bar").value = Math.round(((i + 1) / picked.length) * 100);
    }
    showToast(`Added ${picked.length} file(s) to Vault`);
    loadVault();
  } catch (err) {
    showToast(err.message + (err.status === 413 ? " (100 MB per-file Vault limit)" : ""));
  } finally {
    setTimeout(() => banner.classList.add("hidden"), 600);
  }
});

boot();
