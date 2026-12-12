(() => {
  let activeReportId = null;

  const $ = (id) => document.getElementById(id);

  function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text == null ? "" : String(text);
    return div.innerHTML;
  }

  function setStatus(message, isError = false) {
    const banner = $("statusBanner");
    if (!message) {
      banner.classList.add("hidden");
      return;
    }
    banner.textContent = message;
    banner.classList.toggle("error", isError);
    banner.classList.remove("hidden");
  }

  function setActiveReport(reportId) {
    activeReportId = reportId;
    const disabled = !reportId;
    $("btnExportJson").disabled = disabled;
    $("btnExportHtml").disabled = disabled;
  }

  function renderBars(containerId, items, valueKey, labelKey) {
    const container = $(containerId);
    if (!items || items.length === 0) {
      container.innerHTML = "<p class='subtitle'>No telemetry available yet.</p>";
      return;
    }
    const maxVal = Math.max(...items.map((item) => item[valueKey]), 1);
    container.innerHTML = items
      .map((item) => {
        const pct = Math.max(4, Math.round((item[valueKey] / maxVal) * 100));
        return `
          <div class="bar-row">
            <span class="mono">${escapeHtml(item[labelKey])}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            <span class="mono">${escapeHtml(item[valueKey])}</span>
          </div>
        `;
      })
      .join("");
  }

  function renderPcapAudit(report) {
    setActiveReport(report.id);
    const summary = report.summary || {};
    $("pcapResults").classList.remove("hidden");

    $("kpiRisk").textContent = `${report.risk_score}/100`;
    $("kpiGrade").textContent = report.risk_grade;
    $("kpiPackets").textContent = summary.total_packets ?? 0;
    $("kpiBytes").textContent = `${summary.total_bytes ?? 0} bytes`;
    $("kpiAlerts").textContent = report.alert_count ?? 0;
    $("kpiFlows").textContent = `${summary.unique_flows ?? 0} unique flows`;
    $("kpiDns").textContent = (summary.dns_queries || []).length;
    $("kpiDuration").textContent = `${summary.duration_seconds ?? 0}s window`;

    const protoItems = Object.entries(summary.protocol_counts || {}).map(([name, count]) => ({
      name,
      count,
    }));
    renderBars("protocolChart", protoItems, "count", "name");
    renderBars("talkersChart", report.top_talkers || [], "bytes", "ip");

    const alerts = report.alerts || [];
    $("alertsBody").innerHTML = alerts.length
      ? alerts
          .map(
            (a) => `
          <tr>
            <td class="mono">${escapeHtml(a.rule_id)}</td>
            <td><span class="sev sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
            <td><strong>${escapeHtml(a.title)}</strong><br><span class="subtitle">${escapeHtml(a.category)}</span></td>
            <td class="mono">${escapeHtml(a.source)} &rarr; ${escapeHtml(a.target)}</td>
            <td>${escapeHtml(a.evidence)}<br><span class="subtitle">Fix: ${escapeHtml(a.remediation)}</span></td>
          </tr>
        `
          )
          .join("")
      : "<tr><td colspan='5'>No anomalies detected in this capture.</td></tr>";

    const flows = (summary.flows || []).slice(0, 15);
    $("flowsBody").innerHTML = flows.length
      ? flows
          .map(
            (f) => `
          <tr>
            <td class="mono">${escapeHtml(f.src_ip)}${f.src_port != null ? ":" + f.src_port : ""}</td>
            <td class="mono">${escapeHtml(f.dst_ip)}${f.dst_port != null ? ":" + f.dst_port : ""}</td>
            <td>${escapeHtml(f.protocol)}</td>
            <td>${escapeHtml(f.packets)}</td>
            <td>${escapeHtml(f.bytes)}</td>
          </tr>
        `
          )
          .join("")
      : "<tr><td colspan='5'>No flows decoded.</td></tr>";

    const dns = (summary.dns_queries || []).slice(0, 20);
    $("dnsBody").innerHTML = dns.length
      ? dns
          .map(
            (d) => `
          <tr>
            <td class="mono">${escapeHtml(d.src_ip)}</td>
            <td class="mono">${escapeHtml(d.domain)}</td>
            <td>${escapeHtml(d.packet_index)}</td>
          </tr>
        `
          )
          .join("")
      : "<tr><td colspan='3'>No DNS queries observed.</td></tr>";
  }

  function renderHostScan(report) {
    setActiveReport(report.id);
    $("scanResults").classList.remove("hidden");
    $("scanSummary").innerHTML = `
      Target: <strong class="mono">${escapeHtml(report.target)}</strong> (${escapeHtml(report.resolved_ip)}) &bull;
      Open Ports: <strong>${escapeHtml(report.open_count)}/${escapeHtml(report.ports_scanned)}</strong> &bull;
      Risk: <span class="sev sev-${escapeHtml(report.risk_grade)}">${escapeHtml(report.risk_score)}/100 (${escapeHtml(report.risk_grade)})</span> &bull;
      Duration: ${escapeHtml(report.duration_ms)} ms
    `;

    $("scanBody").innerHTML = (report.all_ports || [])
      .map(
        (p) => `
        <tr>
          <td class="mono">${escapeHtml(p.port)}</td>
          <td><span class="sev sev-${p.state === "OPEN" ? "HIGH" : "NONE"}">${escapeHtml(p.state)}</span></td>
          <td>${escapeHtml(p.service)}</td>
          <td><span class="sev sev-${escapeHtml(p.risk)}">${escapeHtml(p.risk)}</span></td>
          <td class="mono">${escapeHtml(p.latency_ms)} ms</td>
          <td>${escapeHtml(p.advice || "-")} ${p.banner ? `<div class="mono subtitle">${escapeHtml(p.banner)}</div>` : ""}</td>
        </tr>
      `
      )
      .join("");
  }

  async function loadHistory() {
    const res = await fetch("/api/reports?limit=25");
    const data = await res.json();
    const rows = data.reports || [];
    $("historyBody").innerHTML = rows.length
      ? rows
          .map(
            (r) => `
          <tr>
            <td class="mono">#${escapeHtml(r.id)}</td>
            <td>${escapeHtml(r.kind)}</td>
            <td class="mono">${escapeHtml(r.target)}</td>
            <td><span class="sev sev-${escapeHtml(r.risk_grade)}">${escapeHtml(r.risk_score)} (${escapeHtml(r.risk_grade)})</span></td>
            <td>${escapeHtml(r.created_at)}</td>
            <td><button class="btn btn-ghost" data-open-id="${escapeHtml(r.id)}">Open</button></td>
          </tr>
        `
          )
          .join("")
      : "<tr><td colspan='6'>No audit history saved yet.</td></tr>";
  }

  async function runDemoCapture() {
    setStatus("Generating synthetic PCAP and running NetGuard rules...");
    try {
      const res = await fetch("/api/analyze/demo", { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Demo analysis failed");
      renderPcapAudit(data);
      setStatus(`Completed audit #${data.id} for ${data.target} (${data.alert_count} alerts found).`);
      loadHistory();
    } catch (err) {
      setStatus(err.message, true);
    }
  }

  async function uploadPcapFile(file) {
    if (!file) return;
    setStatus(`Uploading and parsing ${file.name}...`);
    try {
      const buffer = await file.arrayBuffer();
      const res = await fetch("/api/analyze/upload", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Filename": file.name,
        },
        body: buffer,
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Upload failed");
      renderPcapAudit(data);
      setStatus(`Completed audit #${data.id} for ${data.target}.`);
      loadHistory();
    } catch (err) {
      setStatus(err.message, true);
    }
  }

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(btn.dataset.tab).classList.add("active");
      if (btn.dataset.tab === "historyTab") loadHistory();
    });
  });

  $("btnRunDemo").addEventListener("click", runDemoCapture);
  $("btnBrowsePcap").addEventListener("click", () => $("pcapInput").click());
  $("pcapInput").addEventListener("change", (e) => uploadPcapFile(e.target.files[0]));

  const dz = $("dropzone");
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("drag-over");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("drag-over"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("drag-over");
    uploadPcapFile(e.dataTransfer.files[0]);
  });

  $("scanForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const host = $("scanHost").value.trim() || "127.0.0.1";
    const preset = $("scanPreset").value;
    const ports = $("scanPorts").value.trim();
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host, preset, ports: ports || null }),
    });
    const data = await res.json();
    if (!res.ok) {
      alert(data.error || "Port audit failed");
      return;
    }
    renderHostScan(data);
    loadHistory();
  });

  $("btnRefreshHistory").addEventListener("click", loadHistory);
  $("historyBody").addEventListener("click", async (e) => {
    const id = e.target.dataset.openId;
    if (!id) return;
    const res = await fetch(`/api/reports/${id}`);
    const report = await res.json();
    if (report.kind === "pcap_audit") {
      document.querySelector('[data-tab="pcapTab"]').click();
      renderPcapAudit(report);
    } else {
      document.querySelector('[data-tab="scanTab"]').click();
      renderHostScan(report);
    }
  });

  $("btnExportJson").addEventListener("click", () => {
    if (activeReportId) window.location.href = `/api/reports/${activeReportId}/export?format=json`;
  });
  $("btnExportHtml").addEventListener("click", () => {
    if (activeReportId) window.location.href = `/api/reports/${activeReportId}/export?format=html`;
  });

  fetch("/api/health")
    .then((r) => r.json())
    .then((d) => {
      $("healthPill").textContent = `Engine Online v${d.version}`;
    })
    .catch(() => {
      $("healthPill").textContent = "Offline";
    });
})();
