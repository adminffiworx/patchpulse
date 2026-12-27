const API_BASE = "http://127.0.0.1:8001";
let allAssets = [];
let allVulns = [];

// DOM Elements
const apiStatusEl = document.getElementById("api-status");
const statAssetsEl = document.getElementById("stat-assets");
const statOpenEl = document.getElementById("stat-open");
const statCriticalEl = document.getElementById("stat-critical");
const statPatchedEl = document.getElementById("stat-patched");

const assetForm = document.getElementById("asset-form");
const vulnForm = document.getElementById("vuln-form");
const vulnAssetSelect = document.getElementById("vuln-asset-id");
const filterStatusSelect = document.getElementById("filter-status");

const vulnsTbody = document.getElementById("vulns-tbody");
const assetsTbody = document.getElementById("assets-tbody");

// Initialize Dashboard
async function init() {
  try {
    const [assetsRes, vulnsRes] = await Promise.all([
      fetch(`${API_BASE}/assets`),
      fetch(`${API_BASE}/vulnerabilities`)
    ]);

    if (!assetsRes.ok || !vulnsRes.ok) throw new Error("API error");

    allAssets = await assetsRes.json();
    allVulns = await vulnsRes.json();

    setApiStatus(true);
    updateStats();
    populateAssetDropdown();
    renderAssets();
    renderVulnerabilities();
  } catch (err) {
    console.error("Failed to load PatchPulse data:", err);
    setApiStatus(false);
  }
}

function setApiStatus(online) {
  if (online) {
    apiStatusEl.textContent = "API ONLINE";
    apiStatusEl.className = "badge badge-low";
  } else {
    apiStatusEl.textContent = "API OFFLINE";
    apiStatusEl.className = "badge badge-critical";
  }
}

function updateStats() {
  statAssetsEl.textContent = allAssets.length;
  const openVulns = allVulns.filter(v => (v.patch_status || "open").toLowerCase() === "open");
  const patchedVulns = allVulns.filter(v => (v.patch_status || "").toLowerCase() === "patched");
  const critHigh = openVulns.filter(v => ["critical", "high"].includes((v.severity || "").toLowerCase()));

  statOpenEl.textContent = openVulns.length;
  statCriticalEl.textContent = critHigh.length;
  statPatchedEl.textContent = patchedVulns.length;
}

function populateAssetDropdown() {
  vulnAssetSelect.innerHTML = `<option value="">Select Target Asset...</option>`;
  allAssets.forEach(asset => {
    const opt = document.createElement("option");
    opt.value = asset.id;
    opt.textContent = `${asset.hostname} (${asset.ip_address})`;
    vulnAssetSelect.appendChild(opt);
  });
}

function renderAssets() {
  if (!allAssets.length) {
    assetsTbody.innerHTML = `<tr><td colspan="7" class="empty-msg">No assets tracked yet.</td></tr>`;
    return;
  }

  assetsTbody.innerHTML = allAssets.map(a => `
    <tr>
      <td>#${a.id}</td>
      <td><strong>${a.hostname}</strong></td>
      <td>${a.ip_address}</td>
      <td>${a.os_name} ${a.os_version}</td>
      <td>${a.owner_agency}</td>
      <td><span class="badge badge-${(a.criticality || "medium").toLowerCase()}">${a.criticality}</span></td>
      <td>
        <button class="btn btn-sm btn-danger" onclick="deleteAsset(${a.id})">Delete</button>
      </td>
    </tr>
  `).join("");
}

function renderVulnerabilities() {
  const filter = filterStatusSelect.value;
  const filtered = allVulns.filter(v => {
    const status = (v.patch_status || "open").toLowerCase();
    return filter === "all" || status === filter;
  });

  if (!filtered.length) {
    vulnsTbody.innerHTML = `<tr><td colspan="7" class="empty-msg">No matching vulnerabilities found.</td></tr>`;
    return;
  }

  vulnsTbody.innerHTML = filtered.map(v => {
    const asset = allAssets.find(a => a.id === v.asset_id);
    const assetLabel = asset ? asset.hostname : `Asset #${v.asset_id}`;
    const status = (v.patch_status || "open").toLowerCase();
    const sev = (v.severity || "medium").toLowerCase();

    return `
      <tr>
        <td><strong>${v.cve_id}</strong></td>
        <td>${assetLabel}</td>
        <td>${v.title}</td>
        <td>${v.cvss_score}</td>
        <td><span class="badge badge-${sev}">${v.severity}</span></td>
        <td><span class="badge ${status === "patched" ? "badge-low" : "badge-high"}">${status}</span></td>
        <td class="action-group">
          ${status !== "patched" ? `<button class="btn btn-sm btn-success" onclick="markPatched(${v.id})">Patch</button>` : ""}
          <button class="btn btn-sm btn-danger" onclick="deleteVuln(${v.id})">Delete</button>
        </td>
      </tr>
    `;
  }).join("");
}

// Form Submissions
assetForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const payload = {
    hostname: document.getElementById("hostname").value.trim(),
    ip_address: document.getElementById("ip_address").value.trim(),
    asset_type: document.getElementById("asset_type").value.trim(),
    os_name: document.getElementById("os_name").value.trim(),
    os_version: document.getElementById("os_version").value.trim(),
    owner_agency: document.getElementById("owner_agency").value.trim(),
    criticality: document.getElementById("criticality").value
  };

  const res = await fetch(`${API_BASE}/assets`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });

  if (res.ok) {
    assetForm.reset();
    await init();
  }
});

vulnForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const payload = {
    asset_id: Number(vulnAssetSelect.value),
    cve_id: document.getElementById("cve_id").value.trim(),
    title: document.getElementById("vuln-title").value.trim(),
    cvss_score: parseFloat(document.getElementById("cvss_score").value),
    severity: document.getElementById("severity").value,
    description: document.getElementById("description").value.trim() || null
  };

  const res = await fetch(`${API_BASE}/vulnerabilities`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });

  if (res.ok) {
    vulnForm.reset();
    await init();
  }
});

// Actions & Filtering
filterStatusSelect.addEventListener("change", renderVulnerabilities);

window.markPatched = async (id) => {
  await fetch(`${API_BASE}/vulnerabilities/${id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ patch_status: "patched" })
  });
  await init();
};

window.deleteVuln = async (id) => {
  await fetch(`${API_BASE}/vulnerabilities/${id}`, { method: "DELETE" });
  await init();
};

window.deleteAsset = async (id) => {
  await fetch(`${API_BASE}/assets/${id}`, { method: "DELETE" });
  await init();
};

init();
