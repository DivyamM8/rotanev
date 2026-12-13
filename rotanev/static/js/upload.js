// Evidence intake: streams each file as a raw request body and, for files up
// to clientHashLimit, also hashes it in the browser so the server can confirm
// the bytes it received are exactly the bytes the investigator selected.
(function () {
  const cfg = window.ROTANEV_UPLOAD;
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const dropzone = document.getElementById("dropzone");
  const input = document.getElementById("fileinput");
  const list = document.getElementById("uploads");
  const source = document.getElementById("source");
  let pending = 0;
  let queue = Promise.resolve();

  const esc = (t) => String(t).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const hex = (buf) => Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");

  async function browserSha256(file) {
    if (!window.crypto?.subtle || file.size > cfg.clientHashLimit) return null;
    return hex(await crypto.subtle.digest("SHA-256", await file.arrayBuffer()));
  }

  function row(file) {
    const el = document.createElement("div");
    el.className = "rt-upload border rounded p-2 mb-2";
    el.innerHTML = `
      <div class="d-flex justify-content-between small"><span class="name text-break"></span><span class="state text-body-secondary">queued</span></div>
      <div class="progress progress-thin mt-1"><div class="progress-bar"></div></div>
      <div class="msg small mt-1"></div>`;
    el.querySelector(".name").textContent = file.name;
    el.querySelector(".progress-bar").style.width = "0%";
    list.prepend(el);
    return {
      state: (t) => (el.querySelector(".state").textContent = t),
      progress: (p) => (el.querySelector(".progress-bar").style.width = p + "%"),
      message: (html, cls) => { const m = el.querySelector(".msg"); m.className = "msg small mt-1 " + (cls || ""); m.innerHTML = html; },
      bar: el.querySelector(".progress-bar"),
    };
  }

  function send(file, ui, clientHash) {
    return new Promise((resolve) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", cfg.url);
      xhr.setRequestHeader("X-CSRFToken", csrf);
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      xhr.setRequestHeader("X-Filename", encodeURIComponent(file.name));
      xhr.setRequestHeader("X-Source", encodeURIComponent(source.value));
      xhr.setRequestHeader("X-Last-Modified", String(file.lastModified));
      if (clientHash) xhr.setRequestHeader("X-Client-SHA256", clientHash);
      xhr.upload.onprogress = (e) => e.lengthComputable && ui.progress(Math.round((e.loaded / e.total) * 100));
      xhr.onload = () => {
        let data = {};
        try { data = JSON.parse(xhr.responseText); } catch (_) { data = { ok: false, error: `Server error (${xhr.status})` }; }
        if (data.ok) {
          ui.state("stored");
          ui.bar.classList.add("bg-success");
          const warn = (data.warnings || []).map((w) => `<div class="text-danger"><i class="bi bi-exclamation-triangle"></i> ${esc(w)}</div>`).join("");
          const verified = clientHash ? '<span class="text-success"><i class="bi bi-check2-circle"></i> transfer verified</span> · ' : "";
          ui.message(`${verified}<a href="${esc(data.url)}">${esc(data.label)}</a> · <span class="hash">SHA-256 ${esc(data.sha256)}</span>${warn}`);
        } else {
          ui.state("rejected");
          ui.bar.classList.add("bg-danger");
          ui.message(esc(data.error), "text-danger");
        }
        resolve();
      };
      xhr.onerror = () => { ui.state("failed"); ui.bar.classList.add("bg-danger"); ui.message("Network error, file not stored.", "text-danger"); resolve(); };
      ui.state("uploading");
      xhr.send(file);
    });
  }

  function enqueue(files) {
    for (const file of files) {
      const ui = row(file);
      pending++;
      // one at a time: keeps evidence numbering in selection order
      queue = queue.then(async () => {
        ui.state("hashing in browser…");
        let clientHash = null;
        try { clientHash = await browserSha256(file); } catch (_) { clientHash = null; }
        await send(file, ui, clientHash);
        if (--pending === 0) setTimeout(() => location.reload(), 2500);
      });
    }
  }

  dropzone.addEventListener("click", () => input.click());
  dropzone.addEventListener("keydown", (e) => (e.key === "Enter" || e.key === " ") && input.click());
  input.addEventListener("change", () => { enqueue(input.files); input.value = ""; });
  ["dragenter", "dragover"].forEach((ev) => dropzone.addEventListener(ev, (e) => { e.preventDefault(); dropzone.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => dropzone.addEventListener(ev, (e) => { e.preventDefault(); dropzone.classList.remove("over"); }));
  dropzone.addEventListener("drop", (e) => enqueue(e.dataTransfer.files));
  window.addEventListener("beforeunload", (e) => { if (pending > 0) { e.preventDefault(); e.returnValue = ""; } });
})();
