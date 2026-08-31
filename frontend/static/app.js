/**
 * USB-Sentinel Guard Web Dashboard Logic
 * Interacts with FastAPI REST endpoints & WebSockets.
 */

let activeScanId = null;
let scanPollInterval = null;
let currentDevices = [];

document.addEventListener('DOMContentLoaded', () => {
  lucide.createIcons();
  initWebSocket();
  refreshAllData();
  setInterval(refreshAllData, 5000);
});

// Tab Switching
function switchTab(tabId) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.add('hidden'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));

  const targetTab = document.getElementById(`tab-${tabId}`);
  const targetBtn = document.getElementById(`tab-btn-${tabId}`);

  if (targetTab) targetTab.classList.remove('hidden');
  if (targetBtn) targetBtn.classList.add('active');
}

// WebSocket Setup
function initWebSocket() {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${protocol}//${window.location.host}/ws/events`;
  const socket = new WebSocket(wsUrl);

  socket.onopen = () => {
    const wsEl = document.getElementById('ws-status');
    if (wsEl) {
      wsEl.className = "flex items-center space-x-2 text-xs bg-emerald-500/10 text-emerald-400 px-3 py-1.5 rounded-full border border-emerald-500/20 font-medium";
      wsEl.innerHTML = `<span class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span><span>LIVE MONITOR ACTIVE</span>`;
    }
  };

  socket.onmessage = (event) => {
    try {
      const msg = JSON.parse(event.data);
      if (msg.event && msg.event.startsWith("USB_")) {
        showToast(`USB Alert: ${msg.event}`, msg.device ? msg.device.name : "Device Event", "info");
        refreshAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  socket.onclose = () => {
    const wsEl = document.getElementById('ws-status');
    if (wsEl) {
      wsEl.className = "flex items-center space-x-2 text-xs bg-rose-500/10 text-rose-400 px-3 py-1.5 rounded-full border border-rose-500/20 font-medium";
      wsEl.innerHTML = `<span class="w-2 h-2 rounded-full bg-rose-400"></span><span>MONITOR DISCONNECTED</span>`;
    }
    setTimeout(initWebSocket, 3000);
  };
}

// Global Refresh
async function refreshAllData() {
  fetchStats();
  fetchDevices();
  fetchQuarantine();
  fetchAuditLogs();
  fetchSettings();
}

async function fetchStats() {
  try {
    const res = await fetch('/api/stats');
    const data = await res.json();

    document.getElementById('stat-devices').innerText = data.connected_devices;
    document.getElementById('stat-badusb').innerText = data.badusb_alerts;
    document.getElementById('stat-quarantine').innerText = data.quarantined_items;
    document.getElementById('stat-scans').innerText = data.total_scans;

    const statusText = document.getElementById('system-status-text');
    const statusBar = document.getElementById('system-status-bar');

    if (data.system_status === "PROTECTED") {
      statusText.innerText = "PROTECTED";
      statusText.className = "text-emerald-400 font-semibold";
      statusBar.className = "bg-emerald-500 h-full w-full";
    } else {
      statusText.innerText = "WARNING";
      statusText.className = "text-amber-400 font-semibold";
      statusBar.className = "bg-amber-500 h-full w-full";
    }
  } catch (e) {
    console.error(e);
  }
}

async function fetchDevices() {
  try {
    const res = await fetch('/api/devices');
    currentDevices = await res.json();

    document.getElementById('badge-device-count').innerText = currentDevices.length;
    renderOverviewDevices(currentDevices);
    renderInspectorDevices(currentDevices);
    renderQuickScanButtons(currentDevices);
  } catch (e) {
    console.error(e);
  }
}

function renderOverviewDevices(devices) {
  const container = document.getElementById('overview-devices-list');
  if (!container) return;

  if (devices.length === 0) {
    container.innerHTML = `
      <div class="bg-cardbg border border-gray-800 rounded-xl p-8 text-center text-gray-500 text-xs">
        <i data-lucide="usb" class="w-8 h-8 mx-auto mb-2 opacity-40"></i>
        <p>No external USB drives currently attached.</p>
      </div>
    `;
    lucide.createIcons();
    return;
  }

  container.innerHTML = devices.map(dev => {
    const isThreat = dev.badusb_rating !== "CLEAN";
    const badgeColor = isThreat ? "bg-rose-500/20 text-rose-400 border-rose-500/30" : "bg-emerald-500/20 text-emerald-400 border-emerald-500/30";

    return `
      <div class="bg-cardbg border border-gray-800 rounded-xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div class="flex items-center space-x-3.5">
          <div class="p-3 bg-gray-900 rounded-lg text-emerald-400 border border-gray-800">
            <i data-lucide="${dev.is_storage ? 'hard-drive' : 'keyboard'}" class="w-5 h-5"></i>
          </div>
          <div>
            <h4 class="text-sm font-semibold text-white flex items-center gap-2">
              ${dev.name}
              <span class="text-[10px] px-2 py-0.5 rounded border font-medium ${badgeColor}">
                ${dev.badusb_rating}
              </span>
            </h4>
            <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-gray-400 mt-1">
              <span>VID:PID: <strong class="text-gray-300">${dev.vendor_id}:${dev.product_id}</strong></span>
              <span>Serial: <strong class="text-gray-300">${dev.serial_number}</strong></span>
              <span>Mount: <strong class="text-emerald-400">${dev.mount_path || 'Not Mounted'}</strong></span>
              <span>Size: <strong class="text-gray-300">${dev.total_size}</strong></span>
            </div>
          </div>
        </div>

        <div class="flex items-center space-x-2">
          ${dev.mount_path ? `
            <button onclick="triggerQuickScan('${dev.mount_path}')" class="px-3 py-1.5 bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-400 text-xs rounded-lg font-medium border border-emerald-500/30 flex items-center space-x-1">
              <i data-lucide="radar" class="w-3.5 h-3.5"></i>
              <span>Scan Drive</span>
            </button>
            <button onclick="ejectDevice('${dev.mount_path}')" class="px-3 py-1.5 bg-gray-800 hover:bg-rose-500/20 text-gray-300 hover:text-rose-400 text-xs rounded-lg font-medium border border-gray-700 flex items-center space-x-1">
              <i data-lucide="eject" class="w-3.5 h-3.5"></i>
              <span>Unmount</span>
            </button>
          ` : ''}
        </div>
      </div>
    `;
  }).join('');
  lucide.createIcons();
}

function renderInspectorDevices(devices) {
  const tbody = document.getElementById('devices-table-body');
  if (!tbody) return;

  if (devices.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" class="py-8 text-center text-gray-500">No active USB devices discovered.</td></tr>`;
    return;
  }

  tbody.innerHTML = devices.map(dev => {
    const isBad = dev.badusb_rating !== "CLEAN";
    const threatBadge = isBad ?
      `<span class="bg-rose-500/20 text-rose-400 px-2 py-0.5 rounded font-medium">${dev.badusb_rating} (${dev.badusb_score})</span>` :
      `<span class="bg-emerald-500/20 text-emerald-400 px-2 py-0.5 rounded font-medium">CLEAN (0)</span>`;

    return `
      <tr class="hover:bg-gray-900/40">
        <td class="py-3 px-4 font-medium text-white">${dev.name}</td>
        <td class="py-3 px-4 font-mono text-gray-300">${dev.vendor_id}:${dev.product_id}</td>
        <td class="py-3 px-4 text-gray-400 font-mono">${dev.serial_number}</td>
        <td class="py-3 px-4 text-gray-300">${dev.interfaces.join(', ')}</td>
        <td class="py-3 px-4 text-emerald-400 font-mono">${dev.mount_path || 'N/A'} <span class="text-gray-500">(${dev.total_size})</span></td>
        <td class="py-3 px-4">${threatBadge}</td>
        <td class="py-3 px-4">
          <select onchange="updatePolicy('${dev.device_id}', '${dev.name}', this.value, '${dev.vendor_id}', '${dev.product_id}', '${dev.serial_number}')" class="bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white focus:outline-none focus:border-emerald-500">
            <option value="trusted" ${dev.policy === 'trusted' ? 'selected' : ''}>Trusted</option>
            <option value="monitored" ${dev.policy === 'monitored' ? 'selected' : ''}>Monitored</option>
            <option value="blocked" ${dev.policy === 'blocked' ? 'selected' : ''}>Blocked</option>
          </select>
        </td>
        <td class="py-3 px-4 text-right">
          ${dev.mount_path ? `
            <button onclick="ejectDevice('${dev.mount_path}')" class="text-rose-400 hover:text-rose-300 text-xs font-medium">Eject</button>
          ` : '-'}
        </td>
      </tr>
    `;
  }).join('');
}

function renderQuickScanButtons(devices) {
  const container = document.getElementById('quick-scan-buttons');
  if (!container) return;

  const mounted = devices.filter(d => d.mount_path);
  if (mounted.length === 0) {
    container.innerHTML = `<span class="text-gray-600 italic">No USB storage volumes mounted.</span>`;
    return;
  }

  container.innerHTML = mounted.map(dev => `
    <button onclick="triggerQuickScan('${dev.mount_path}')" class="px-2.5 py-1 bg-gray-800 hover:bg-gray-700 text-emerald-400 rounded border border-gray-700 font-mono text-[11px] flex items-center gap-1">
      <i data-lucide="play" class="w-3 h-3"></i>
      <span>${dev.name} (${dev.mount_path})</span>
    </button>
  `).join('');
  lucide.createIcons();
}

function triggerQuickScan(mountPath) {
  switchTab('scanner');
  document.getElementById('scan-target-input').value = mountPath;
  startManualScan();
}

async function startManualScan() {
  const targetPath = document.getElementById('scan-target-input').value.trim();
  if (!targetPath) {
    showToast("Input Required", "Please specify a USB mount or folder path to scan.", "error");
    return;
  }

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({target_path: targetPath})
    });

    if (!res.ok) {
      const err = await res.json();
      showToast("Scan Error", err.detail || "Failed to start scan.", "error");
      return;
    }

    const data = await res.json();
    activeScanId = data.scan_id;
    showToast("Scan Started", `Scanning target '${targetPath}'...`, "info");

    document.getElementById('scan-progress-box').classList.remove('hidden');
    if (scanPollInterval) clearInterval(scanPollInterval);
    scanPollInterval = setInterval(pollScanStatus, 1000);
  } catch (e) {
    console.error(e);
  }
}

async function pollScanStatus() {
  if (!activeScanId) return;

  try {
    const res = await fetch(`/api/scan/status/${activeScanId}`);
    const data = await res.json();

    document.getElementById('scan-progress-text').innerText = `${data.progress}%`;
    document.getElementById('scan-progress-bar').style.width = `${data.progress}%`;
    document.getElementById('scan-scanned-count').innerText = data.files_scanned;
    document.getElementById('scan-threats-count').innerText = data.threats_found;

    if (data.status === "COMPLETED") {
      clearInterval(scanPollInterval);
      document.getElementById('scan-progress-box').classList.add('hidden');
      showToast("Scan Completed", `Scanned ${data.files_scanned} files. Found ${data.threats_found} threats.`, data.threats_found > 0 ? "error" : "success");
      renderScanResults(data.results || []);
      refreshAllData();
    }
  } catch (e) {
    console.error(e);
  }
}

function renderScanResults(results) {
  const tbody = document.getElementById('scan-results-table');
  const summary = document.getElementById('scan-results-summary');

  if (results.length === 0) {
    summary.innerText = "Clean Scan! No malware or suspicious threats detected.";
    tbody.innerHTML = `<tr><td colspan="6" class="py-8 text-center text-emerald-400 font-medium">✅ Target is clean. No threats identified.</td></tr>`;
    return;
  }

  summary.innerText = `Flagged ${results.length} suspicious file(s).`;
  tbody.innerHTML = results.map(r => {
    const severityColor = r.severity === 'CRITICAL' || r.severity === 'MALICIOUS' ? 'bg-rose-500/20 text-rose-400' : 'bg-amber-500/20 text-amber-400';
    const indicators = r.threat_indicators.join('<br>');

    return `
      <tr class="hover:bg-gray-900/40">
        <td class="py-3 px-4 font-semibold text-white">${r.filename}</td>
        <td class="py-3 px-4 text-gray-300">${indicators}</td>
        <td class="py-3 px-4 font-mono text-gray-400 text-[11px] truncate max-w-xs" title="${r.file_path}">${r.file_path}</td>
        <td class="py-3 px-4 font-bold text-amber-400">${r.risk_score} / 100</td>
        <td class="py-3 px-4"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${severityColor}">${r.severity}</span></td>
        <td class="py-3 px-4 text-right">
          <button onclick="handleQuarantineAction('quarantine', '${r.file_path.replace(/\\/g, '\\\\')}', '${r.threat_indicators[0]}', '${r.severity}', '${r.sha256}')" class="px-2.5 py-1 bg-rose-600 hover:bg-rose-500 text-white rounded text-xs font-semibold">Quarantine</button>
        </td>
      </tr>
    `;
  }).join('');
}

async function fetchQuarantine() {
  try {
    const res = await fetch('/api/quarantine');
    const items = await res.json();

    const activeItems = items.filter(i => i.status === 'QUARANTINED');
    document.getElementById('badge-quarantine-count').innerText = activeItems.length;

    const tbody = document.getElementById('quarantine-table-body');
    if (!tbody) return;

    if (activeItems.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="py-8 text-center text-gray-500">Vault empty. No quarantined files.</td></tr>`;
      return;
    }

    tbody.innerHTML = activeItems.map(q => `
      <tr class="hover:bg-gray-900/40">
        <td class="py-3 px-4 font-mono text-emerald-400">${q.quarantine_id}</td>
        <td class="py-3 px-4 font-mono text-gray-300 truncate max-w-xs" title="${q.original_path}">${q.original_path}</td>
        <td class="py-3 px-4 text-rose-400 font-medium">${q.threat_name}</td>
        <td class="py-3 px-4 font-mono text-gray-500 text-[11px] truncate max-w-[120px]" title="${q.file_hash}">${q.file_hash}</td>
        <td class="py-3 px-4 text-gray-400 text-[11px]">${q.quarantined_at.replace('T', ' ').slice(0, 19)}</td>
        <td class="py-3 px-4 text-right space-x-2">
          <button onclick="handleQuarantineAction('restore', null, null, null, null, '${q.quarantine_id}')" class="text-emerald-400 hover:underline">Restore</button>
          <button onclick="handleQuarantineAction('delete', null, null, null, null, '${q.quarantine_id}')" class="text-rose-400 hover:underline">Delete</button>
        </td>
      </tr>
    `).join('');
  } catch (e) {
    console.error(e);
  }
}

async function handleQuarantineAction(action, filePath, threatName, severity, fileHash, qId) {
  try {
    const res = await fetch('/api/quarantine/action', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        action: action,
        file_path: filePath,
        threat_name: threatName,
        severity: severity,
        file_hash: fileHash,
        quarantine_id: qId
      })
    });

    if (res.ok) {
      showToast("Quarantine Action", `File action '${action}' completed successfully.`, "success");
      refreshAllData();
    } else {
      const err = await res.json();
      showToast("Error", err.detail || "Action failed.", "error");
    }
  } catch (e) {
    console.error(e);
  }
}

async function ejectDevice(mountPath) {
  try {
    const res = await fetch('/api/devices/eject', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({mount_path: mountPath})
    });

    if (res.ok) {
      showToast("USB Ejected", `Drive at '${mountPath}' unmounted safely.`, "success");
      refreshAllData();
    } else {
      const err = await res.json();
      showToast("Eject Failed", err.detail || "Could not unmount volume.", "error");
    }
  } catch (e) {
    console.error(e);
  }
}

async function updatePolicy(deviceId, name, policy, vid, pid, serial) {
  try {
    await fetch('/api/devices/policy', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        device_id: deviceId,
        name: name,
        policy: policy,
        vendor_id: vid,
        product_id: pid,
        serial_number: serial
      })
    });
    showToast("Policy Updated", `Set '${name}' policy to '${policy}'.`, "success");
    refreshAllData();
  } catch (e) {
    console.error(e);
  }
}

async function fetchAuditLogs() {
  try {
    const res = await fetch('/api/audit-logs');
    const logs = await res.json();

    const feed = document.getElementById('overview-log-feed');
    if (feed) {
      feed.innerHTML = logs.slice(0, 15).map(l => {
        const color = l.severity === 'MALICIOUS' || l.severity === 'CRITICAL' ? 'text-rose-400' : 'text-emerald-400';
        return `
          <div class="bg-gray-900/80 p-2 rounded border border-gray-800/60 flex items-start space-x-2">
            <span class="${color} font-bold">•</span>
            <div class="flex-1 overflow-hidden">
              <div class="flex items-center justify-between text-[10px] text-gray-500">
                <span class="font-bold text-gray-400">${l.event_type}</span>
                <span>${l.timestamp.slice(11, 19)}</span>
              </div>
              <p class="text-[11px] text-gray-300 truncate">${l.details}</p>
            </div>
          </div>
        `;
      }).join('');
    }

    const tbody = document.getElementById('audit-table-body');
    if (tbody) {
      tbody.innerHTML = logs.map(l => `
        <tr class="hover:bg-gray-900/40">
          <td class="py-2.5 px-4 text-gray-400 font-mono">${l.timestamp.replace('T', ' ').slice(0, 19)}</td>
          <td class="py-2.5 px-4 font-semibold text-white">${l.event_type}</td>
          <td class="py-2.5 px-4 font-mono text-emerald-400">${l.mount_path || l.device_name || '-'}</td>
          <td class="py-2.5 px-4 text-gray-300">${l.details}</td>
          <td class="py-2.5 px-4"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${l.severity === 'MALICIOUS' ? 'bg-rose-500/20 text-rose-400' : 'bg-gray-800 text-gray-400'}">${l.severity}</span></td>
        </tr>
      `).join('');
    }
  } catch (e) {
    console.error(e);
  }
}

async function fetchSettings() {
  try {
    const res = await fetch('/api/settings');
    const settings = await res.json();

    if (document.getElementById('setting-auto-scan')) {
      document.getElementById('setting-auto-scan').checked = settings.auto_scan === 'true';
    }
    if (document.getElementById('setting-auto-quarantine')) {
      document.getElementById('setting-auto-quarantine').checked = settings.auto_quarantine === 'true';
    }
    if (document.getElementById('setting-vt-key') && settings.virustotal_api_key) {
      document.getElementById('setting-vt-key').value = settings.virustotal_api_key;
    }
    if (document.getElementById('setting-entropy')) {
      document.getElementById('setting-entropy').value = settings.entropy_threshold || "7.5";
    }
  } catch (e) {
    console.error(e);
  }
}

async function saveSettingToggle(key, value) {
  try {
    await fetch('/api/settings', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({key: key, value: value ? "true" : "false"})
    });
    showToast("Setting Saved", `Updated ${key} to ${value}.`, "success");
  } catch (e) {
    console.error(e);
  }
}

async function saveSettingValue(key, val) {
  try {
    await fetch('/api/settings', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({key: key, value: String(val)})
    });
    showToast("Setting Saved", `Updated ${key}.`, "success");
  } catch (e) {
    console.error(e);
  }
}

async function saveVTKey() {
  const key = document.getElementById('setting-vt-key').value.trim();
  await saveSettingValue('virustotal_api_key', key);
}

function exportLogs(format) {
  window.open(`/api/audit-logs`, '_blank');
}

function showToast(title, message, type = "info") {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const bg = type === "error" ? "bg-rose-900/90 border-rose-500" : type === "success" ? "bg-emerald-900/90 border-emerald-500" : "bg-gray-900/90 border-blue-500";

  const el = document.createElement('div');
  el.className = `toast pointer-events-auto p-4 rounded-xl border ${bg} text-white shadow-xl max-w-sm flex items-start space-x-3`;
  el.innerHTML = `
    <div>
      <h5 class="text-xs font-bold">${title}</h5>
      <p class="text-xs text-gray-200 mt-0.5">${message}</p>
    </div>
  `;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4000);
}
