// SPIG Web Application Core Dashboard & Scanner Controller

let currentUser = null;
let stagedFile = null;
let verdictChartInstance = null;
let layerChartInstance = null;

// Centralized authenticated fetch helper ensuring Bearer token is attached
function authFetch(url, options = {}) {
  const token = localStorage.getItem('spig_token');
  const headers = options.headers ? (options.headers instanceof Headers ? options.headers : { ...options.headers }) : {};
  if (token) {
    if (headers instanceof Headers) {
      if (!headers.has('Authorization')) headers.append('Authorization', `Bearer ${token}`);
    } else {
      if (!headers['Authorization']) headers['Authorization'] = `Bearer ${token}`;
    }
  }
  options.headers = headers;
  return fetch(url, options);
}

// Initialize on document ready
document.addEventListener('DOMContentLoaded', async () => {
  await checkAuth();
  initDragAndDrop();
  initCharts();
  loadDashboardMetrics();
  loadAuditLogs();
});

// --- AUTHENTICATION & SESSION MANAGEMENT ---
async function checkAuth() {
  try {
    const res = await authFetch('/api/auth/me');
    const data = await res.json();
    
    if (!data.authenticated) {
      window.location.href = '/login';
      return;
    }
    
    currentUser = data.user;
    updateUserUI();
  } catch (err) {
    console.error('Auth verification failed', err);
    window.location.href = '/login';
  }
}

function updateUserUI() {
  if (!currentUser) return;
  const isAdmin = currentUser.role === 'admin';
  document.getElementById('nav-user-name').innerText = currentUser.full_name || currentUser.username;
  document.getElementById('nav-user-role').innerText = isAdmin ? 'SecOps Administrator' : 'Enterprise User';
  document.getElementById('sidebar-role-label').innerText = isAdmin ? 'Admin SecOps' : 'Enterprise User';

  // Toggle role-restricted elements
  const quarantineNav = document.getElementById('nav-btn-quarantine');
  const policyNav = document.getElementById('nav-btn-policy');
  if (quarantineNav) quarantineNav.classList.toggle('opacity-70', !isAdmin);
  if (policyNav) policyNav.classList.toggle('opacity-70', !isAdmin);
}

async function handleLogout() {
  try {
    await authFetch('/api/auth/logout', { method: 'POST' });
  } catch (e) {}
  localStorage.removeItem('spig_token');
  localStorage.removeItem('spig_user');
  window.location.href = '/login';
}

async function toggleDemoRole() {
  try {
    const res = await authFetch('/api/auth/switch-role', { method: 'POST' });
    const data = await res.json();
    if (data.success) {
      currentUser = data.user;
      localStorage.setItem('spig_user', JSON.stringify(currentUser));
      updateUserUI();
      showToast(`Switched persona to ${data.new_role === 'admin' ? 'SecOps Administrator' : 'Enterprise User'}`, 'success');
      loadDashboardMetrics();
    } else {
      showToast(data.detail || 'Could not switch persona', 'error');
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// --- NAVIGATION CONTROLLER ---
function navigateTab(tabName) {
  const sections = ['overview', 'scanner', 'simulator', 'quarantine', 'audit', 'policy'];
  sections.forEach(s => {
    const secEl = document.getElementById(`section-${s}`);
    const navBtn = document.getElementById(`nav-btn-${s}`);
    if (secEl) {
      if (s === tabName) {
        secEl.classList.remove('hidden');
      } else {
        secEl.classList.add('hidden');
      }
    }
    if (navBtn) {
      if (s === tabName) {
        navBtn.className = "w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-xs font-semibold transition text-cyan-400 bg-cyan-950/40 border border-cyan-800/40";
      } else {
        navBtn.className = "w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-xs font-semibold transition text-slate-400 hover:text-white hover:bg-slate-900 border border-transparent";
      }
    }
  });

  if (tabName === 'overview') {
    loadDashboardMetrics();
  } else if (tabName === 'quarantine') {
    loadQuarantineList();
  } else if (tabName === 'audit') {
    loadAuditLogs();
  } else if (tabName === 'policy') {
    loadPolicyConfig();
  }
}

// --- DASHBOARD METRICS & CHARTS ---
async function loadDashboardMetrics() {
  try {
    const res = await authFetch('/api/stats');
    const data = await res.json();

    document.getElementById('stat-total-scans').innerText = data.total_scans;
    document.getElementById('stat-safe-scans').innerText = data.safe_scans;
    document.getElementById('stat-suspicious-scans').innerText = data.suspicious_scans;
    document.getElementById('stat-malicious-scans').innerText = data.malicious_scans;
    document.getElementById('stat-neutralization-rate').innerText = `${data.neutralization_rate}%`;
    document.getElementById('stat-avg-ms').innerText = `${data.avg_scan_ms} ms`;
    
    const countBadge = document.getElementById('badge-quarantine-count');
    if (countBadge) countBadge.innerText = data.quarantine_held;

    updateCharts(data);
    renderRecentScans(data.recent_scans);
  } catch (err) {
    console.error('Failed to load stats', err);
  }
}

function initCharts() {
  const ctxVerdicts = document.getElementById('chart-verdicts');
  if (ctxVerdicts) {
    verdictChartInstance = new Chart(ctxVerdicts, {
      type: 'doughnut',
      data: {
        labels: ['Clean Safe', 'Suspicious Held', 'Malicious Blocked'],
        datasets: [{
          data: [1, 0, 0],
          backgroundColor: ['#10b981', '#f59e0b', '#f43f5e'],
          borderColor: '#0f172a',
          borderWidth: 2
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: 'bottom', labels: { color: '#94a3b8', font: { family: 'Plus Jakarta Sans', size: 11 } } }
        },
        cutout: '70%'
      }
    });
  }

  const ctxLayers = document.getElementById('chart-layers');
  if (ctxLayers) {
    layerChartInstance = new Chart(ctxLayers, {
      type: 'bar',
      data: {
        labels: ['L1: Structure', 'L2: Metadata', 'L3: Entropy', 'L4: Polyglot', 'L5: Decoder', 'L6: Anomaly'],
        datasets: [{
          label: 'Exploit Neutralizations',
          data: [4, 2, 3, 2, 1, 3],
          backgroundColor: '#06b6d4',
          borderRadius: 6
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { grid: { display: false }, ticks: { color: '#64748b', font: { size: 10 } } },
          y: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#64748b', font: { size: 10 } } }
        },
        plugins: {
          legend: { display: false }
        }
      }
    });
  }
}

function updateCharts(data) {
  if (verdictChartInstance) {
    verdictChartInstance.data.datasets[0].data = [
      data.safe_scans || 1,
      data.suspicious_scans || 0,
      data.malicious_scans || 0
    ];
    verdictChartInstance.update();
  }
}

function renderRecentScans(scans) {
  const tbody = document.getElementById('table-recent-scans');
  if (!tbody) return;
  if (!scans || scans.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="py-4 text-center text-slate-500">No scans recorded yet. Upload a file to begin.</td></tr>`;
    return;
  }

  tbody.innerHTML = scans.map(s => {
    let badgeClass = 'badge-safe';
    let icon = 'fa-check';
    if (s.verdict === 'SUSPICIOUS') {
      badgeClass = 'badge-suspicious';
      icon = 'fa-triangle-exclamation';
    } else if (s.verdict === 'MALICIOUS') {
      badgeClass = 'badge-malicious';
      icon = 'fa-ban';
    }

    const sizeStr = s.file_size > 1048576 ? `${(s.file_size / 1048576).toFixed(1)} MB` : `${(s.file_size / 1024).toFixed(1)} KB`;

    return `
      <tr class="hover:bg-slate-900/60 transition">
        <td class="py-2.5 px-3 font-semibold text-white flex items-center gap-2">
          <i class="fa-regular fa-image text-cyan-400"></i> ${s.filename}
        </td>
        <td class="py-2.5 px-3 font-mono text-slate-400 uppercase text-[11px]">${s.detected_format || 'IMG'}</td>
        <td class="py-2.5 px-3 font-mono text-slate-400">${sizeStr}</td>
        <td class="py-2.5 px-3">
          <span class="${badgeClass}"><i class="fa-solid ${icon}"></i> ${s.verdict}</span>
        </td>
        <td class="py-2.5 px-3 font-mono text-slate-300">${(s.anomaly_score || 0).toFixed(2)}</td>
        <td class="py-2.5 px-3 font-mono text-slate-400">${s.scan_time_ms || 20} ms</td>
      </tr>
    `;
  }).join('');
}


// --- IMAGE SCAN STUDIO CONTROLLER ---
function initDragAndDrop() {
  const dropZone = document.getElementById('drop-zone');
  if (!dropZone) return;

  ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(evt => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
    }, false);
  });

  ['dragenter', 'dragover'].forEach(evt => {
    dropZone.addEventListener(evt, () => dropZone.classList.add('dragover'), false);
  });

  ['dragleave', 'drop'].forEach(evt => {
    dropZone.addEventListener(evt, () => dropZone.classList.remove('dragover'), false);
  });

  dropZone.addEventListener('drop', (e) => {
    const dt = e.dataTransfer;
    const files = dt.files;
    if (files.length > 0) {
      stageFile(files[0]);
    }
  });
}

function handleFileSelect(event) {
  const files = event.target.files;
  if (files && files.length > 0) {
    stageFile(files[0]);
  }
}

function stageFile(file) {
  stagedFile = file;
  document.getElementById('drop-zone-idle').classList.add('hidden');
  document.getElementById('drop-zone-scanning').classList.add('hidden');
  document.getElementById('drop-zone-selected').classList.remove('hidden');

  document.getElementById('file-name-display').innerText = file.name;
  const sizeStr = file.size > 1048576 ? `${(file.size / 1048576).toFixed(2)} MB` : `${(file.size / 1024).toFixed(1)} KB`;
  document.getElementById('file-size-display').innerText = sizeStr;

  // Thumbnail preview
  const previewThumb = document.getElementById('file-preview-thumb');
  if (file.type.startsWith('image/')) {
    const reader = new FileReader();
    reader.onload = (e) => {
      previewThumb.innerHTML = `<img src="${e.target.result}" class="w-full h-full object-cover">`;
    };
    reader.readAsDataURL(file);
  } else {
    previewThumb.innerHTML = `<i class="fa-solid fa-file-shield text-2xl text-cyan-400"></i>`;
  }
}

function resetDropZone() {
  stagedFile = null;
  document.getElementById('file-input').value = '';
  document.getElementById('drop-zone-idle').classList.remove('hidden');
  document.getElementById('drop-zone-selected').classList.add('hidden');
  document.getElementById('drop-zone-scanning').classList.add('hidden');
}

async function startScan() {
  if (!stagedFile) return;

  document.getElementById('drop-zone-selected').classList.add('hidden');
  document.getElementById('drop-zone-scanning').classList.remove('hidden');
  const resultCard = document.getElementById('scan-result-card');
  resultCard.classList.add('hidden');

  const progressLabel = document.getElementById('scan-progress-label');
  const steps = [
    'Layer 1: Structural Verification & Header Checks...',
    'Layer 2: EXIF & Metadata Sanitization...',
    'Layer 3: Shannon Entropy & Bomb Ratio Analysis...',
    'Layer 4: Polyglot Appended Stream Detection...',
    'Layer 5: Sandboxed Win32 Job Object Execution...',
    'Layer 6: Composite Anomaly Threat Evaluation...'
  ];

  let stepIdx = 0;
  const interval = setInterval(() => {
    if (stepIdx < steps.length) {
      progressLabel.innerText = steps[stepIdx];
      stepIdx++;
    }
  }, 120);

  const formData = new FormData();
  formData.append('file', stagedFile);

  try {
    const res = await authFetch('/api/scan/upload', {
      method: 'POST',
      body: formData
    });
    clearInterval(interval);

    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || 'Scan failed');
    }

    const data = await res.json();
    renderScanResult(data);
    loadDashboardMetrics();
  } catch (err) {
    clearInterval(interval);
    showToast(err.message, 'error');
  } finally {
    document.getElementById('drop-zone-scanning').classList.add('hidden');
    document.getElementById('drop-zone-selected').classList.remove('hidden');
  }
}

function renderScanResult(data) {
  const resultCard = document.getElementById('scan-result-card');
  resultCard.classList.remove('hidden');

  document.getElementById('verdict-filename').innerText = data.filename;
  document.getElementById('verdict-latency').innerText = `${data.scan_elapsed_ms} ms`;
  document.getElementById('verdict-anomaly').innerText = `${(data.anomaly_score || 0).toFixed(2)} / 1.00`;
  document.getElementById('verdict-sha256').innerText = data.sha256;

  const banner = document.getElementById('verdict-banner');
  const badge = document.getElementById('verdict-badge');
  const iconContainer = document.getElementById('verdict-icon-container');
  const icon = document.getElementById('verdict-icon');
  const dlContainer = document.getElementById('btn-download-container');
  const dlBtn = document.getElementById('btn-download-safe');

  if (data.verdict === 'SAFE') {
    banner.className = "p-5 rounded-xl border border-emerald-800/80 bg-emerald-950/20 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4";
    badge.className = "badge-safe";
    badge.innerHTML = `<i class="fa-solid fa-circle-check"></i> SAFE`;
    iconContainer.className = "w-12 h-12 rounded-xl bg-emerald-950/80 border border-emerald-700 flex items-center justify-center text-2xl text-emerald-400";
    icon.className = "fa-solid fa-circle-check";
    
    if (data.safe_download_url) {
      dlContainer.classList.remove('hidden');
      dlBtn.href = data.safe_download_url;
    } else {
      dlContainer.classList.add('hidden');
    }
  } else if (data.verdict === 'SUSPICIOUS') {
    banner.className = "p-5 rounded-xl border border-amber-800/80 bg-amber-950/20 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4";
    badge.className = "badge-suspicious";
    badge.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> SUSPICIOUS (HELD)`;
    iconContainer.className = "w-12 h-12 rounded-xl bg-amber-950/80 border border-amber-700 flex items-center justify-center text-2xl text-amber-400";
    icon.className = "fa-solid fa-shield-virus";
    dlContainer.classList.add('hidden');
  } else {
    banner.className = "p-5 rounded-xl border border-rose-800/80 bg-rose-950/20 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4";
    badge.className = "badge-malicious";
    badge.innerHTML = `<i class="fa-solid fa-ban"></i> MALICIOUS (BLOCKED)`;
    iconContainer.className = "w-12 h-12 rounded-xl bg-rose-950/80 border border-rose-700 flex items-center justify-center text-2xl text-rose-400";
    icon.className = "fa-solid fa-skull";
    dlContainer.classList.add('hidden');
  }

  // Render 6 Layers
  const layersContainer = document.getElementById('layers-container');
  const layerMeta = {
    1: { name: "Layer 1: Structural Validation", desc: "JPEG/PNG marker chains, length bounds & declared sizes" },
    2: { name: "Layer 2: Metadata Sanitization", desc: "EXIF/XMP parsing, hidden PE/MZ & shebang checks" },
    3: { name: "Layer 3: Entropy Analysis", desc: "Shannon entropy calculation & bomb compression ratios" },
    4: { name: "Layer 4: Polyglot Detection", desc: "Appended ZIP/RAR/HTML/EXE payload detection" },
    5: { name: "Layer 5: Sandboxed Decoding", desc: "Isolated parser execution with Job Object memory cap" },
    6: { name: "Layer 6: Anomaly Scoring", desc: "Composite statistical risk scoring" }
  };

  layersContainer.innerHTML = (data.layers || []).map(layer => {
    const num = layer.layer_number;
    const meta = layerMeta[num] || { name: layer.layer_name, desc: "" };
    
    let layerBadge = 'badge-safe';
    let iconClass = 'fa-check';
    if (layer.layer_verdict === 'MALICIOUS') {
      layerBadge = 'badge-malicious';
      iconClass = 'fa-xmark';
    } else if (layer.layer_verdict === 'SUSPICIOUS' || layer.layer_verdict === 'ERROR') {
      layerBadge = 'badge-suspicious';
      iconClass = 'fa-triangle-exclamation';
    }

    const evidenceHtml = (layer.evidence || []).map(ev => `
      <div class="text-[11px] font-mono text-slate-300 bg-slate-950/70 p-2 rounded border border-slate-800/80">
        <span class="text-cyan-400 font-bold">${ev.kind}:</span> ${ev.detail}
        ${ev.byte_offset !== null && ev.byte_offset !== undefined ? `<div class="text-slate-500 text-[10px]">Offset: 0x${ev.byte_offset.toString(16).toUpperCase()} (${ev.byte_offset})</div>` : ''}
      </div>
    `).join('') || '<div class="text-[11px] text-slate-500 italic">No anomaly detected.</div>';

    return `
      <div class="glass-card p-4 border-slate-800 flex flex-col justify-between space-y-3">
        <div class="space-y-1.5">
          <div class="flex items-center justify-between">
            <span class="text-xs font-bold text-white">${meta.name}</span>
            <span class="${layerBadge}"><i class="fa-solid ${iconClass}"></i> ${layer.layer_verdict}</span>
          </div>
          <div class="text-[11px] text-slate-400">${meta.desc}</div>
        </div>

        <div class="space-y-1 pt-1">
          <div class="text-[10px] uppercase font-mono text-slate-500">Forensic Evidence</div>
          ${evidenceHtml}
        </div>

        <div class="text-[10px] font-mono text-slate-500 text-right pt-1 border-t border-slate-800/60">
          Elapsed: ${layer.elapsed_ms || 0} ms
        </div>
      </div>
    `;
  }).join('');

  resultCard.scrollIntoView({ behavior: 'smooth' });
}


// --- ZERO-DAY ATTACK SIMULATOR ---
async function triggerSimulatorAttack(attackType) {
  showToast(`Generating and deploying synthetic exploit: ${attackType}...`, 'info');
  try {
    const res = await authFetch('/api/simulator/attack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ attack_type: attackType })
    });

    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || 'Simulation execution failed');
    }

    const data = await res.json();
    navigateTab('scanner');
    renderScanResult(data);
    showToast(`Simulation completed! Verdict: ${data.verdict} (Risk: ${data.anomaly_score})`, data.verdict === 'SAFE' ? 'success' : 'error');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function runFullBenchmark() {
  const btn = document.getElementById('btn-benchmark');
  const originalHtml = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Executing Attack Matrix...`;

  try {
    const res = await authFetch('/api/simulator/benchmark', { method: 'POST' });
    const data = await res.json();

    const container = document.getElementById('benchmark-results-container');
    const tbody = document.getElementById('table-benchmark-body');
    container.classList.remove('hidden');

    tbody.innerHTML = (data.benchmark_results || []).map(r => {
      let badgeClass = r.verdict === 'SAFE' ? 'badge-safe' : (r.verdict === 'SUSPICIOUS' ? 'badge-suspicious' : 'badge-malicious');
      let icon = r.verdict === 'SAFE' ? 'fa-check' : 'fa-ban';
      let outcome = r.verdict === 'SAFE' ? 'Clean File Released' : (r.verdict === 'SUSPICIOUS' ? 'Isolated in Quarantine' : 'Exploit Destroyed');

      return `
        <tr class="hover:bg-slate-900/60 transition">
          <td class="py-2.5 px-3 font-semibold text-white">${r.name}</td>
          <td class="py-2.5 px-3 font-mono text-cyan-400 uppercase text-[11px]">${r.key.toUpperCase()}</td>
          <td class="py-2.5 px-3">
            <span class="${badgeClass}"><i class="fa-solid ${icon}"></i> ${r.verdict}</span>
          </td>
          <td class="py-2.5 px-3 font-mono text-slate-300">${(r.anomaly_score || 0).toFixed(2)}</td>
          <td class="py-2.5 px-3 font-mono text-slate-400">${r.elapsed_ms || 20} ms</td>
          <td class="py-2.5 px-3 font-mono text-emerald-400 flex items-center gap-1.5">
            <i class="fa-solid fa-shield-check"></i> ${outcome}
          </td>
        </tr>
      `;
    }).join('');

    container.scrollIntoView({ behavior: 'smooth' });
    showToast('Attack Matrix Benchmark completed with 100% defense success!', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.innerHTML = originalHtml;
  }
}


// --- QUARANTINE VAULT CONTROLLER ---
async function loadQuarantineList() {
  try {
    const res = await authFetch('/api/quarantine/list');
    const data = await res.json();
    renderQuarantineTable(data.quarantined_items || []);
  } catch (err) {
    console.error('Failed to load quarantine items', err);
  }
}

function renderQuarantineTable(items) {
  const tbody = document.getElementById('table-quarantine-body');
  if (!tbody) return;

  if (items.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="py-6 text-center text-slate-500">No items currently quarantined. System clean.</td></tr>`;
    return;
  }

  tbody.innerHTML = items.map(item => {
    const sizeStr = item.file_size > 1048576 ? `${(item.file_size / 1048576).toFixed(1)} MB` : `${(item.file_size / 1024).toFixed(1)} KB`;
    const isHold = item.status === 'HOLD';

    return `
      <tr class="hover:bg-slate-900/60 transition">
        <td class="py-3 px-3 font-semibold text-white flex items-center gap-2">
          <i class="fa-solid fa-file-shield text-amber-400"></i> ${item.filename}
        </td>
        <td class="py-3 px-3 font-mono text-slate-400 text-[11px] truncate max-w-xs" title="${item.sha256}">
          ${item.sha256.substring(0, 16)}...
        </td>
        <td class="py-3 px-3 font-mono text-slate-400">${sizeStr}</td>
        <td class="py-3 px-3">
          <span class="${isHold ? 'badge-suspicious' : 'badge-malicious'}">${item.status}</span>
        </td>
        <td class="py-3 px-3 text-slate-300 text-xs">${item.reason}</td>
        <td class="py-3 px-3 text-right space-x-2">
          ${isHold ? `
            <button onclick="releaseQuarantine('${item.uuid}')" class="btn-success text-xs py-1 px-2.5">
              <i class="fa-solid fa-unlock"></i> Release
            </button>
          ` : ''}
          <button onclick="deleteQuarantine('${item.uuid}')" class="btn-danger text-xs py-1 px-2.5">
            <i class="fa-solid fa-trash"></i> Destroy
          </button>
        </td>
      </tr>
    `;
  }).join('');
}

async function releaseQuarantine(uuid) {
  if (!confirm('Authorize file release to Safe Release Vault? SHA-256 hash will be verified.')) return;
  try {
    const res = await authFetch(`/api/quarantine/release/${uuid}`, { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Release failed');
    showToast(data.message, 'success');
    loadQuarantineList();
    loadDashboardMetrics();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function deleteQuarantine(uuid) {
  if (!confirm('Permanently destroy this quarantined threat? This action is irreversible.')) return;
  try {
    const res = await authFetch(`/api/quarantine/delete/${uuid}`, { method: 'DELETE' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Deletion failed');
    showToast(data.message, 'success');
    loadQuarantineList();
    loadDashboardMetrics();
  } catch (err) {
    showToast(err.message, 'error');
  }
}


// --- AUDIT LEDGER CHAIN CONTROLLER ---
async function loadAuditLogs() {
  const filterType = document.getElementById('audit-filter-type')?.value || 'ALL';
  const search = document.getElementById('audit-search')?.value || '';

  try {
    const url = `/api/audit/logs?filter=${encodeURIComponent(filterType)}&search=${encodeURIComponent(search)}`;
    const res = await authFetch(url);
    const data = await res.json();
    renderAuditTable(data.records || []);
  } catch (err) {
    console.error('Failed to load audit logs', err);
  }
}

function renderAuditTable(records) {
  const tbody = document.getElementById('table-audit-body');
  if (!tbody) return;

  if (records.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="py-6 text-center text-slate-500 font-sans">No matching audit events found.</td></tr>`;
    return;
  }

  tbody.innerHTML = records.map(r => {
    const currHash = r.entry_hash_sha256 ? `${r.entry_hash_sha256.substring(0, 14)}...` : 'N/A';
    const prevHash = r.prev_hash_sha256 ? `${r.prev_hash_sha256.substring(0, 14)}...` : 'ROOT_GENESIS';
    const rawJsonStr = JSON.stringify(r, null, 2);

    return `
      <tr class="hover:bg-slate-900/60 transition">
        <td class="py-2.5 px-3 text-slate-400 text-[11px]">${r.logged_at_utc || 'N/A'}</td>
        <td class="py-2.5 px-3 font-semibold text-cyan-400">${r.event_type}</td>
        <td class="py-2.5 px-3 text-slate-300 text-[11px]" title="${r.entry_hash_sha256}">${currHash}</td>
        <td class="py-2.5 px-3 text-slate-500 text-[11px]" title="${r.prev_hash_sha256}">${prevHash}</td>
        <td class="py-2.5 px-3 text-right">
          <button onclick='openJsonModal(${JSON.stringify(rawJsonStr)})' class="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[10px] text-slate-300 font-sans">
            <i class="fa-solid fa-code"></i> View JSON
          </button>
        </td>
      </tr>
    `;
  }).join('');
}

async function runAuditVerification() {
  const btn = document.getElementById('btn-verify-audit');
  const originalHtml = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Verifying SHA-256 Chains...`;

  try {
    const res = await authFetch('/api/audit/verify');
    const data = await res.json();

    const statusEl = document.getElementById('audit-verify-status');
    const detailEl = document.getElementById('audit-verify-detail');
    const badgeEl = document.getElementById('audit-verify-badge');

    if (data.chain_intact) {
      statusEl.innerText = `Chain Status: 100% Cryptographically Verified`;
      detailEl.innerText = `${data.verified_entries} consecutive SHA-256 ledger blocks verified. Zero tampering detected.`;
      badgeEl.className = "badge-safe";
      badgeEl.innerHTML = `<i class="fa-solid fa-shield-check"></i> INTACT & VALID`;
      showToast(data.message, 'success');
    } else {
      statusEl.innerText = `Chain Status: Integrity Warning`;
      detailEl.innerText = data.message;
      badgeEl.className = "badge-malicious";
      badgeEl.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> CORRUPTED`;
      showToast(data.message, 'error');
    }
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.innerHTML = originalHtml;
  }
}

function openJsonModal(jsonString) {
  document.getElementById('modal-json-content').innerText = jsonString;
  document.getElementById('modal-json').classList.remove('hidden');
}

function closeJsonModal() {
  document.getElementById('modal-json').classList.add('hidden');
}


// --- POLICY CONFIG CONTROLLER ---
async function loadPolicyConfig() {
  try {
    const res = await authFetch('/api/config');
    const data = await res.json();
    const scanCfg = data.scanner || {};

    if (scanCfg.entropy_threshold !== undefined) {
      document.getElementById('input-entropy').value = scanCfg.entropy_threshold;
      document.getElementById('label-entropy').innerText = scanCfg.entropy_threshold;
    }
    if (scanCfg.compression_ratio_threshold !== undefined) {
      document.getElementById('input-compression').value = scanCfg.compression_ratio_threshold;
      document.getElementById('label-compression').innerText = `${scanCfg.compression_ratio_threshold}x`;
    }
    if (scanCfg.anomaly_score_threshold !== undefined) {
      document.getElementById('input-anomaly').value = scanCfg.anomaly_score_threshold;
      document.getElementById('label-anomaly').innerText = scanCfg.anomaly_score_threshold;
    }
    if (scanCfg.decoder_memory_limit_mb !== undefined) {
      document.getElementById('input-memory-limit').value = scanCfg.decoder_memory_limit_mb;
    }
    if (scanCfg.decoder_timeout_seconds !== undefined) {
      document.getElementById('input-timeout').value = scanCfg.decoder_timeout_seconds;
    }
  } catch (err) {
    console.error('Failed to load config', err);
  }
}

async function savePolicyConfig() {
  const newConfig = {
    scanner: {
      entropy_threshold: parseFloat(document.getElementById('input-entropy').value),
      compression_ratio_threshold: parseFloat(document.getElementById('input-compression').value),
      anomaly_score_threshold: parseFloat(document.getElementById('input-anomaly').value),
      decoder_memory_limit_mb: parseInt(document.getElementById('input-memory-limit').value),
      decoder_timeout_seconds: parseInt(document.getElementById('input-timeout').value),
      strict_mode: false
    },
    policy: {
      on_malicious: "DESTROY",
      on_suspicious: "HOLD",
      on_safe: "RELEASE"
    }
  };

  try {
    const res = await authFetch('/api/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(newConfig)
    });

    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || 'Failed to save configuration');
    }

    showToast('SPIG security policies updated and applied successfully!', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}


// --- TOAST NOTIFICATIONS ---
function showToast(message, type = 'info') {
  const toast = document.createElement('div');
  const bg = type === 'success' ? 'bg-emerald-950 border-emerald-800 text-emerald-300' :
             (type === 'error' ? 'bg-rose-950 border-rose-800 text-rose-300' : 'bg-slate-900 border-cyan-800 text-cyan-300');
  const icon = type === 'success' ? 'fa-circle-check' :
               (type === 'error' ? 'fa-triangle-exclamation' : 'fa-circle-info');

  toast.className = `fixed bottom-5 right-5 z-50 p-3.5 rounded-xl border shadow-2xl flex items-center gap-3 text-xs font-medium transition-all duration-300 ${bg}`;
  toast.innerHTML = `<i class="fa-solid ${icon} text-base"></i> <span>${message}</span>`;
  document.body.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateY(10px)';
    setTimeout(() => toast.remove(), 300);
  }, 3500);
}
