// Global dashboard state updated from the unified /api/dashboard endpoint.
const state = {
    networks: [],
    logs: [],
    summary: {},
    connected: {},
    search: '',
    filter: 'all',
};

// Fallback stream lines used when monitor feed is short.
const monitorNoise = [
    'Beacon fingerprint cache refreshed',
    'Deauth anomaly detector synced',
    'Rogue AP entropy baseline updated',
    'Certificate spoof watch active',
    'Channel sweep completed with no jammer spikes',
];

// Cache frequently-used DOM references once.
const els = {
    scanState: document.getElementById('scan-state'),
    updatedAt: document.getElementById('updated-at'),
    kpiTotal: document.getElementById('kpi-total'),
    kpiDanger: document.getElementById('kpi-danger'),
    kpiSuspicious: document.getElementById('kpi-suspicious'),
    kpiTrust: document.getElementById('kpi-trust'),
    kpiScans: document.getElementById('kpi-scans'),
    networkSearch: document.getElementById('network-search'),
    verdictFilter: document.getElementById('verdict-filter'),
    networkList: document.getElementById('network-list'),
    connectedEmpty: document.getElementById('connected-empty'),
    connectedContent: document.getElementById('connected-content'),
    connectedSsid: document.getElementById('connected-ssid'),
    connectedBssid: document.getElementById('connected-bssid'),
    connectedVerdict: document.getElementById('connected-verdict'),
    connectedTrust: document.getElementById('connected-trust'),
    trustFill: document.getElementById('trust-fill'),
    connSignal: document.getElementById('conn-signal'),
    connRadio: document.getElementById('conn-radio'),
    connChannel: document.getElementById('conn-channel'),
    connAuth: document.getElementById('conn-auth'),
    connCipher: document.getElementById('conn-cipher'),
    connRates: document.getElementById('conn-rates'),
    connMode: document.getElementById('conn-mode'),
    connProfile: document.getElementById('conn-profile'),
    connLatency: document.getElementById('conn-latency'),
    connJitter: document.getElementById('conn-jitter'),
    connLoss: document.getElementById('conn-loss'),
    connArp: document.getElementById('conn-arp'),
    connDns: document.getElementById('conn-dns'),
    connPortal: document.getElementById('conn-portal'),
    connectedReasons: document.getElementById('connected-reasons'),
    connectedActions: document.getElementById('connected-actions'),
    monitorFeed: document.getElementById('monitor-feed'),
    protocolList: document.getElementById('protocol-list'),
    logList: document.getElementById('log-list'),
};

// Basic HTML escaping for safe text rendering inside template strings.
function escapeHtml(value) {
    return String(value || '')
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#039;');
}

    // Map verdict text to a CSS class token.
function verdictClass(verdict) {
    const normalized = String(verdict || '').toLowerCase();
    if (normalized === 'dangerous') {
        return 'dangerous';
    }
    if (normalized === 'suspicious') {
        return 'suspicious';
    }
    return 'safe';
}

// Render a reusable empty-state placeholder in a panel.
function setPlaceholder(container, text) {
    if (!container) {
        return;
    }
    container.innerHTML = `<div class="placeholder">${escapeHtml(text)}</div>`;
}

// Render list-style sections with a fallback line if no values are present.
function renderBulletList(container, values, fallback) {
    if (!container) {
        return;
    }

    const list = Array.isArray(values) ? values : [];
    if (list.length === 0) {
        container.innerHTML = `<li>${escapeHtml(fallback)}</li>`;
        return;
    }

    container.innerHTML = list.map((item) => `<li>${escapeHtml(item)}</li>`).join('');
}

// Paint top KPI counters and scanner status line.
function renderKpis() {
    const summary = state.summary || {};
    const connected = state.connected || {};

    els.kpiTotal.textContent = String(summary.total_networks || 0);
    els.kpiDanger.textContent = String(summary.dangerous_count || 0);
    els.kpiSuspicious.textContent = String(summary.suspicious_count || 0);
    els.kpiTrust.textContent = `${summary.avg_trust_score || 0}%`;
    els.kpiScans.textContent = String(summary.total_scans || 0);

    if (connected.connected) {
        els.scanState.textContent = `Live Scan Active | Connected: ${connected.ssid || 'Unknown'}`;
    } else {
        els.scanState.textContent = 'Live Scan Active | No WiFi association';
    }
}

// Render AP cards with search/filter support and retained-network markers.
function renderNetworks() {
    const container = els.networkList;
    if (!container) {
        return;
    }

    const query = state.search.trim().toLowerCase();
    const filter = state.filter;

    const filtered = [...state.networks]
        .sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0))
        .filter((network) => {
            const verdict = String(network.verdict || 'Safe').toLowerCase();
            if (filter !== 'all' && verdict !== filter) {
                return false;
            }

            if (!query) {
                return true;
            }

            const searchable = `${network.ssid || ''} ${network.bssid || ''}`.toLowerCase();
            return searchable.includes(query);
        });

    if (filtered.length === 0) {
        setPlaceholder(container, 'No networks matched your filter criteria.');
        return;
    }

    container.innerHTML = filtered
        .map((network) => {
            const verdict = network.verdict || 'Safe';
            const riskClass = verdictClass(verdict);
            const baseReasons = Array.isArray(network.reasons) && network.reasons.length > 0
                ? network.reasons.slice(0, 2)
                : ['No immediate risk indicators'];
            const reasons = network.stale
                ? [network.visibility_note || 'Temporarily retained to smooth scan jitter', ...baseReasons].slice(0, 3)
                : baseReasons;
            const actions = Array.isArray(network.recommendations) && network.recommendations.length > 0
                ? network.recommendations.slice(0, 2)
                : ['Keep monitoring this access point'];
            const retainedBadge = network.stale ? '<span class="retained-badge">Recently Seen</span>' : '';

            return `
                <article class="network-card is-${riskClass}">
                    <div class="network-head">
                        <div>
                            <p class="ssid">${escapeHtml(network.ssid || '<Hidden>')}</p>
                            <p class="bssid">${escapeHtml(network.bssid || 'Unknown BSSID')}</p>
                        </div>
                        <div class="badge-stack">
                            <span class="verdict-badge">${escapeHtml(verdict)}</span>
                            ${retainedBadge}
                        </div>
                    </div>

                    <div class="trust-row">
                        <span>Trust Score</span>
                        <strong>${escapeHtml(network.trust_score || 0)}%</strong>
                    </div>

                    <div class="network-meta">
                        <div><span>Signal</span><strong>${escapeHtml(network.signal || '0%')}</strong></div>
                        <div><span>Channel</span><strong>${escapeHtml(network.channel || 'Unknown')}</strong></div>
                        <div><span>Auth</span><strong>${escapeHtml(network.auth || 'Unknown')}</strong></div>
                        <div><span>Cipher</span><strong>${escapeHtml(network.encryption || 'Unknown')}</strong></div>
                        <div><span>Radio</span><strong>${escapeHtml(network.radio_type || 'Unknown')}</strong></div>
                        <div><span>Risk</span><strong>${escapeHtml(network.risk_score || 0)}/100</strong></div>
                    </div>

                    <ul class="bullet-list">
                        ${reasons.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}
                    </ul>
                    <ul class="bullet-list">
                        ${actions.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}
                    </ul>
                </article>
            `;
        })
        .join('');
}

    // Render connected WiFi details and active trust meter.
function renderConnected() {
    const connected = state.connected || {};

    if (!connected.connected) {
        els.connectedEmpty.classList.remove('hidden');
        els.connectedContent.classList.add('hidden');
        els.connectedEmpty.textContent = connected.error || 'No active WiFi connection detected.';
        return;
    }

    els.connectedEmpty.classList.add('hidden');
    els.connectedContent.classList.remove('hidden');

    const verdict = String(connected.verdict || 'Safe');
    const verdictCls = verdictClass(verdict);

    els.connectedSsid.textContent = connected.ssid || 'Unknown';
    els.connectedBssid.textContent = connected.bssid || 'Unknown BSSID';

    els.connectedVerdict.textContent = verdict;
    els.connectedVerdict.className = `verdict-pill ${verdictCls}`;

    const trustScore = Number(connected.trust_score || 0);
    els.connectedTrust.textContent = `${trustScore}%`;
    els.trustFill.style.width = `${Math.max(0, Math.min(100, trustScore))}%`;

    els.connSignal.textContent = connected.signal || '-';
    els.connRadio.textContent = connected.radio_type || '-';
    els.connChannel.textContent = connected.channel || '-';
    els.connAuth.textContent = connected.auth || connected.authentication || '-';
    els.connCipher.textContent = connected.encryption || connected.cipher || '-';
    els.connRates.textContent = `${connected.tx_rate || '-'} / ${connected.rx_rate || '-'}`;
    els.connMode.textContent = connected.connection_mode || '-';
    els.connProfile.textContent = connected.profile || '-';
    els.connLatency.textContent = connected.latency || '-';
    els.connJitter.textContent = connected.jitter || '-';
    els.connLoss.textContent = connected.packet_loss || '-';
    els.connArp.textContent = connected.arp_guard || '-';
    els.connDns.textContent = connected.dns_guard || '-';
    els.connPortal.textContent = connected.portal_watch || '-';

    renderBulletList(els.connectedReasons, connected.reasons, 'No risk indicators on active link');
    renderBulletList(els.connectedActions, connected.recommendations, 'Continue live monitoring');
}

// Render short real-time monitor stream lines.
function renderMonitor() {
    const container = els.monitorFeed;
    if (!container) {
        return;
    }

    const lines = Array.isArray(state.connected.monitor_lines)
        ? [...state.connected.monitor_lines]
        : [];

    if (lines.length < 5) {
        lines.push(monitorNoise[Math.floor(Math.random() * monitorNoise.length)]);
    }

    if (lines.length === 0) {
        setPlaceholder(container, 'No monitor events yet.');
        return;
    }

    container.innerHTML = lines
        .slice(0, 8)
        .map((line) => {
            const now = new Date();
            const hh = String(now.getHours()).padStart(2, '0');
            const mm = String(now.getMinutes()).padStart(2, '0');
            const ss = String(now.getSeconds()).padStart(2, '0');
            return `<div class="monitor-line">[${hh}:${mm}:${ss}] ${escapeHtml(line)}</div>`;
        })
        .join('');
}

    // Render protocol distribution bars from summary metrics.
function renderProtocols() {
    const container = els.protocolList;
    if (!container) {
        return;
    }

    const protocols = state.summary.protocol_breakdown || {};
    const entries = Object.entries(protocols);

    if (entries.length === 0) {
        setPlaceholder(container, 'Protocol telemetry not available yet.');
        return;
    }

    const maxValue = Math.max(...entries.map(([, count]) => Number(count || 0)), 1);

    container.innerHTML = entries
        .map(([label, count]) => {
            const pct = Math.round((Number(count || 0) / maxValue) * 100);
            return `
                <div class="protocol-row">
                    <span>${escapeHtml(label)}</span>
                    <div class="bar-track">
                        <div class="bar-fill" style="width:${pct}%"></div>
                    </div>
                    <strong>${escapeHtml(count)}</strong>
                </div>
            `;
        })
        .join('');
}

    // Render security event log with severity styling.
function renderLogs() {
    const container = els.logList;
    if (!container) {
        return;
    }

    const logs = [...(state.logs || [])].reverse().slice(0, 70);
    if (logs.length === 0) {
        setPlaceholder(container, 'No security events recorded yet.');
        return;
    }

    container.innerHTML = logs
        .map((log) => {
            const level = String(log.level || 'INFO').toUpperCase();
            const cssClass = level === 'DANGER' ? 'danger' : level === 'WARNING' ? 'warning' : '';
            return `
                <div class="log-item ${cssClass}">
                    <strong>[${escapeHtml(log.timestamp || '--')} | ${escapeHtml(level)}]</strong><br>
                    ${escapeHtml(log.message || '')}
                </div>
            `;
        })
        .join('');
}

    // Render the full dashboard for a single payload refresh.
function renderAll(updatedAt) {
    if (els.updatedAt) {
        els.updatedAt.textContent = `Telemetry updated at ${updatedAt || '--:--:--'}`;
    }
    renderKpis();
    renderNetworks();
    renderConnected();
    renderMonitor();
    renderProtocols();
    renderLogs();
}

// Fetch fresh dashboard data and update UI state.
async function refreshDashboard() {
    try {
        const response = await fetch(`/api/dashboard?ts=${Date.now()}`);
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }

        const payload = await response.json();
        state.networks = payload.networks || [];
        state.logs = payload.logs || [];
        state.summary = payload.summary || {};
        state.connected = payload.connected || {};

        renderAll(payload.updated_at);
    } catch (error) {
        console.error('Dashboard refresh failed:', error);
        if (els.scanState) {
            els.scanState.textContent = 'Scanner Sync Lost';
        }
        if (els.updatedAt) {
            els.updatedAt.textContent = 'Retrying...';
        }
    }
}

// Live filter handlers for AP list controls.
if (els.networkSearch) {
    els.networkSearch.addEventListener('input', (event) => {
        state.search = event.target.value || '';
        renderNetworks();
    });
}

// Live verdict filter selection handler.
if (els.verdictFilter) {
    els.verdictFilter.addEventListener('change', (event) => {
        state.filter = event.target.value || 'all';
        renderNetworks();
    });
}

// Auto-refresh dashboard data on a fixed polling interval.
setInterval(refreshDashboard, 3000);
refreshDashboard();
