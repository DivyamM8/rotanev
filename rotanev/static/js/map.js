(function () {
  const points = window.ROTANEV_POINTS;
  const esc = (t) => String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

  const map = L.map("map");
  L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
    maxZoom: 19,
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
  }).addTo(map);

  const markers = {};
  const bounds = [];
  for (const p of points) {
    const latlng = [p.lat, p.lon];
    bounds.push(latlng);
    const popup = `
      <div class="fw-semibold"><a href="${esc(p.url)}">${esc(p.label)}</a> · ${esc(p.filename)}</div>
      <div class="mono small">${p.lat.toFixed(6)}, ${p.lon.toFixed(6)}${p.alt != null ? ` · ${esc(p.alt)} m` : ""}</div>
      ${p.captured ? `<div class="small">Captured ${esc(p.captured)}${p.tz_known ? "" : " (local time, timezone unknown)"}</div>` : ""}
      ${p.device ? `<div class="small">${esc(p.device)}</div>` : ""}
      ${p.flags ? `<div class="small text-danger">${p.flags} anomaly flag(s)</div>` : ""}`;
    markers[p.id] = L.marker(latlng, { title: p.label }).addTo(map).bindPopup(popup);
  }
  if (bounds.length === 1) map.setView(bounds[0], 15);
  else map.fitBounds(bounds, { padding: [40, 40] });

  // Movement path: only points with a capture time, in capture order
  const ordered = points.filter((p) => p.order).sort((a, b) => a.order.localeCompare(b.order));
  const path = L.polyline(ordered.map((p) => [p.lat, p.lon]), { color: "#d63384", weight: 3, dashArray: "6 6" });
  document.getElementById("show-path").addEventListener("change", (e) => (e.target.checked ? path.addTo(map) : path.remove()));

  document.querySelectorAll("[data-focus]").forEach((a) =>
    a.addEventListener("click", (e) => {
      e.preventDefault();
      const m = markers[a.dataset.focus];
      map.setView(m.getLatLng(), Math.max(map.getZoom(), 15));
      m.openPopup();
    })
  );
})();
