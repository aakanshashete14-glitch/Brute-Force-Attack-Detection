const $ = id => document.getElementById(id);
let refreshTimer;

function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, ch => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[ch]);
}

function renderChart(items) {
    const chart = $("chart");
    if (!items || !items.length) {
        chart.innerHTML = '<p class="empty">No login activity found in the log.</p>';
        return;
    }
    const max = Math.max(1, ...items.flatMap(x => [x.failed, x.success]));
    chart.innerHTML = items.map(item => {
        const fh = Math.max(2, item.failed / max * 115);
        const sh = Math.max(2, item.success / max * 115);
        return `<div class="chart-col"><div class="bars">
            <div class="bar failed" style="height:${fh}px" title="Failed: ${item.failed}"></div>
            <div class="bar success" style="height:${sh}px" title="Successful: ${item.success}"></div>
            </div><div class="chart-label">${escapeHtml(item.time)}</div></div>`;
    }).join("");
}

function renderAlerts(alerts) {
    const body = $("alerts-body");
    if (!alerts.length) {
        body.innerHTML = '<tr><td colspan="5" class="empty">No alerts match your filters.</td></tr>';
    } else {
        body.innerHTML = alerts.map(a => `<tr>
            <td>${escapeHtml(a.ip)}</td><td>${escapeHtml(a.username)}</td>
            <td>${Number(a.attempts)}</td><td>${escapeHtml(a.time)}</td>
            <td><span class="status-tag">${escapeHtml(a.status)}</span></td></tr>`).join("");
    }
    $("alert-count").textContent = `${alerts.length} matching alert${alerts.length === 1 ? "" : "s"}`;
}

function renderEvents(events) {
    const body = $("events-body");
    if (!events.length) {
        body.innerHTML = '<tr><td colspan="4" class="empty">No login events found.</td></tr>';
        return;
    }
    body.innerHTML = events.map(e => `<tr>
        <td>${escapeHtml(e.timestamp)}</td><td>${escapeHtml(e.ip)}</td>
        <td>${escapeHtml(e.username)}</td>
        <td><span class="${e.status === "SUCCESS" ? "success-tag" : "status-tag"}">${escapeHtml(e.status)}</span></td>
        </tr>`).join("");
}

function updateExportLink() {
    const params = new URLSearchParams({
        q: $("search").value.trim(),
        status: $("status-filter").value,
        date: $("date-filter").value
    });
    $("export-link").href = `/export/alerts.csv?${params.toString()}`;
}

async function refreshDashboard() {
    const params = new URLSearchParams({
        q: $("search").value.trim(),
        status: $("status-filter").value,
        date: $("date-filter").value
    });
    updateExportLink();
    try {
        const response = await fetch(`/api/dashboard?${params.toString()}`, {cache: "no-store"});
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Unable to load dashboard.");

        $("total").textContent = data.total;
        $("successful").textContent = data.successful;
        $("failed").textContent = data.failed;
        $("suspicious").textContent = data.suspicious_ips;
        $("side-rule").textContent = `${data.threshold} failed attempts`;
        $("side-window").textContent = data.window;
        $("rule-number").textContent = data.threshold;
        $("rule-threshold").textContent = `${data.threshold} attempts`;
        $("rule-time").textContent = `${data.window} seconds`;
        $("updated").textContent = `Updated ${data.last_updated}`;
        renderChart(data.chart);
        renderAlerts(data.alerts);
        renderEvents(data.recent_events);
        if (data.email && data.email.sent > 0) {
            showToast(`${data.email.sent} email alert(s) sent.`);
        }
    } catch (error) {
        $("chart").innerHTML = `<p class="empty">${escapeHtml(error.message)}</p>`;
        $("alerts-body").innerHTML = `<tr><td colspan="5" class="empty">Check the CSV file and refresh.</td></tr>`;
    }
}

function showToast(message) {
    const toast = $("toast");
    toast.textContent = message;
    toast.classList.add("show");
    clearTimeout(refreshTimer);
    setTimeout(() => toast.classList.remove("show"), 3500);
}

let debounce;
["search", "status-filter", "date-filter"].forEach(id => {
    $(id).addEventListener(id === "search" ? "input" : "change", () => {
        clearTimeout(debounce);
        debounce = setTimeout(refreshDashboard, 250);
    });
});
$("clear-filters").addEventListener("click", () => {
    $("search").value = "";
    $("status-filter").value = "ALL";
    $("date-filter").value = "";
    refreshDashboard();
});

refreshDashboard();
setInterval(refreshDashboard, 5000);
