/* FamCloud Public Share & Drop Link client logic (strict-CSP compliant). */
const shareId = window.location.pathname.replace(/\/+$/, "").split("/").pop();
const loadingEl = document.getElementById("share-loading");
const errBox = document.getElementById("share-error-box");
const activeBox = document.getElementById("share-active-box");
const passEl = document.getElementById("public-passcode");
const statusEl = document.getElementById("public-status");
let meta = null;

function showStatus(msg, isErr = true) {
  statusEl.textContent = msg;
  statusEl.classList.toggle("hidden", !msg);
  statusEl.classList.toggle("error-text", isErr);
  statusEl.classList.toggle("success-text", !isErr);
}

async function loadMeta() {
  const res = await fetch(`/api/public/share/${encodeURIComponent(shareId)}`);
  loadingEl.classList.add("hidden");
  if (!res.ok) {
    errBox.classList.remove("hidden");
    document.getElementById("share-err-msg").textContent = "This link does not exist or was removed.";
    return;
  }
  meta = await res.json();
  if (meta.status !== "active") {
    errBox.classList.remove("hidden");
    document.getElementById("share-err-title").textContent =
      meta.status === "exhausted" ? "Burned After Reading" : "Link Expired";
    document.getElementById("share-err-msg").textContent =
      meta.status === "exhausted"
        ? "This one-time download link has already been used."
        : "This share link is no longer active.";
    return;
  }

  activeBox.classList.remove("hidden");
  document.getElementById("share-title").textContent = meta.label;
  document.getElementById("share-kind-pill").textContent =
    meta.kind === "drop" ? "Upload Drop Link" : "Shared Download";
  if (meta.downloads_left !== null) {
    document.getElementById("share-meta").textContent =
      meta.kind === "drop"
        ? `Remaining uploads: ${meta.downloads_left}`
        : `Remaining downloads: ${meta.downloads_left}`;
  }
  if (meta.needs_passcode) passEl.classList.remove("hidden");
  if (meta.kind === "download") {
    document.getElementById("public-download-area").classList.remove("hidden");
  } else {
    document.getElementById("public-drop-area").classList.remove("hidden");
  }
}

document.getElementById("btn-public-download").addEventListener("click", async () => {
  showStatus("");
  const res = await fetch(`/api/public/share/${encodeURIComponent(shareId)}/download`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-FamDrive-CSRF": "1",
    },
    body: JSON.stringify({ passcode: passEl.value || null }),
  });
  if (!res.ok) {
    const d = await res.json().catch(() => ({}));
    showStatus(d.detail || "Download failed");
    return;
  }
  const blob = await res.blob();
  const cd = res.headers.get("Content-Disposition") || "";
  const utf8Match = cd.match(/filename\*=UTF-8''([^;\s]+)/i);
  const asciiMatch = cd.match(/filename="([^"]+)"/);
  const name = utf8Match
    ? decodeURIComponent(utf8Match[1])
    : (asciiMatch ? asciiMatch[1] : meta.label || "download");
  const a = document.createElement("a");
  const blobUrl = URL.createObjectURL(blob);
  a.href = blobUrl;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 5000);
  showStatus("Download started!", false);
  if (meta.downloads_left === 1) {
    setTimeout(() => window.location.reload(), 1200);
  }
});

document.getElementById("btn-public-upload").addEventListener("click", async () => {
  const files = document.getElementById("public-file-input").files;
  if (!files.length) return showStatus("Pick at least one file first.");
  showStatus("");
  const log = document.getElementById("public-upload-log");
  log.textContent = "";
  for (const file of files) {
    const fd = new FormData();
    if (passEl.value) fd.append("passcode", passEl.value);
    fd.append("file", file);
    const headers = { "X-FamDrive-CSRF": "1" };
    if (passEl.value) headers["X-Share-Passcode"] = passEl.value;
    const res = await fetch(`/api/public/share/${encodeURIComponent(shareId)}/upload`, {
      method: "POST",
      headers,
      body: fd,
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      return showStatus(d.detail || `Failed uploading ${file.name}`);
    }
    const out = await res.json();
    log.textContent += `Uploaded ${out.saved_as}  `;
  }
  showStatus("All files sent to FamCloud!", false);
});

loadMeta();
