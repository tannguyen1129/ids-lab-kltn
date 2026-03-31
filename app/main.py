from __future__ import annotations

import shutil
from datetime import datetime
from pathlib import Path
import uuid

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, FileResponse

from .config import INCOMING_DIR, ensure_dirs
from .db import (
    fetch_one,
    get_latest_actions,
    get_latest_inferences,
    get_latest_raw_events,
    get_latest_thresholds,
    get_summary,
    init_db,
    insert_raw_event,
)
from .execute_playbook import execute_action

app = FastAPI(title="IDS Lab Admin Console", version="1.1.0")

# =========================================================
# INCLUDE NEW EXPERIMENTS API
# =========================================================
try:
    from app.api_experiments import router as experiments_router
    app.include_router(experiments_router)
except Exception as exc:
    # Không làm app chết chỉ vì router experiments lỗi import
    print(f"[WARN] Could not include experiments_router: {exc}")


# =========================================================
# STARTUP
# =========================================================
@app.on_event("startup")
def startup():
    ensure_dirs()
    init_db()


# =========================================================
# BASIC ROUTES
# =========================================================
@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(DASHBOARD_HTML)


# =========================================================
# OLD DASHBOARD APIs - GIỮ NGUYÊN
# =========================================================
@app.get("/api/dashboard")
def dashboard():
    return {
        "summary": get_summary(),
        "raw_events": get_latest_raw_events(20),
        "thresholds": get_latest_thresholds(20),
        "inferences": get_latest_inferences(20),
        "actions": get_latest_actions(20),
    }


@app.get("/api/raw-events")
def raw_events(limit: int = 20):
    return get_latest_raw_events(limit)


@app.get("/api/thresholds")
def thresholds(limit: int = 20):
    return get_latest_thresholds(limit)


@app.get("/api/inferences")
def inferences(limit: int = 20):
    return get_latest_inferences(limit)


@app.get("/api/actions")
def actions(limit: int = 20):
    return get_latest_actions(limit)


# =========================================================
# UPLOAD PCAP - GIỮ NGUYÊN
# =========================================================
@app.post("/api/upload-pcap")
async def upload_pcap(file: UploadFile = File(...)):
    if not file.filename or not file.filename.endswith(".pcap"):
        raise HTTPException(status_code=400, detail="Only .pcap files are accepted.")

    original_name = Path(file.filename).name
    safe_stem = Path(original_name).stem.replace(" ", "_")
    suffix = Path(original_name).suffix
    job_id = datetime.utcnow().strftime("%Y%m%d%H%M%S") + "_" + uuid.uuid4().hex[:8]
    saved_name = f"{safe_stem}__{job_id}{suffix}"

    target_path = INCOMING_DIR / saved_name
    with target_path.open("wb") as f:
        shutil.copyfileobj(file.file, f)

    raw_id = insert_raw_event(
        source_type="upload",
        source_host="dashboard",
        event_type="pcap_upload",
        message=f"PCAP uploaded: {original_name} -> {saved_name}",
        pcap_file=str(target_path),
        metadata={
            "original_name": original_name,
            "saved_name": saved_name,
        },
    )

    return {
        "ok": True,
        "raw_event_id": raw_id,
        "original_name": original_name,
        "saved_name": saved_name,
        "saved_to": str(target_path),
    }


# =========================================================
# RUN ACTION - GIỮ NGUYÊN
# =========================================================
@app.post("/api/run-action")
def run_action(
    inference_id: int = Form(...),
    src_ip: str = Form(...),
    action_type: str = Form(...),
    target_host: str = Form("target-01"),
):
    if action_type not in {"review", "respond"}:
        raise HTTPException(status_code=400, detail="action_type must be review or respond")

    inference = fetch_one("SELECT * FROM inference_results WHERE id = ?", (inference_id,))
    if not inference:
        raise HTTPException(status_code=404, detail=f"inference_id={inference_id} not found")

    result = execute_action(
        inference_id=inference_id,
        action_type=action_type,
        src_ip=src_ip,
        predicted_label=inference.get("predicted_label"),
        decision_level=inference.get("decision_level"),
        target_host=target_host,
    )
    return result


# =========================================================
# NEW EXPERIMENTS DASHBOARD FILE ROUTES
# =========================================================
@app.get("/dashboard/experiments")
def dashboard_experiments():
    html_path = Path(__file__).with_name("dashboard_experiments.html")
    if not html_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"dashboard_experiments.html not found: {html_path}",
        )
    return FileResponse(str(html_path), media_type="text/html")


@app.get("/dashboard_experiments.js")
def dashboard_experiments_js_root():
    js_path = Path(__file__).with_name("dashboard_experiments.js")
    if not js_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"dashboard_experiments.js not found: {js_path}",
        )
    return FileResponse(str(js_path), media_type="application/javascript")


@app.get("/dashboard/dashboard_experiments.js")
def dashboard_experiments_js_nested():
    js_path = Path(__file__).with_name("dashboard_experiments.js")
    if not js_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"dashboard_experiments.js not found: {js_path}",
        )
    return FileResponse(str(js_path), media_type="application/javascript")


# =========================================================
# OLD INLINE DASHBOARD HTML
# =========================================================
DASHBOARD_HTML = r"""
<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8"/>
  <title>IDS Lab Admin Control Console</title>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <script src="https://cdn.tailwindcss.com"></script>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
  <style>
    ::-webkit-scrollbar { width: 8px; height: 8px; }
    ::-webkit-scrollbar-track { background: #1e293b; border-radius: 4px; }
    ::-webkit-scrollbar-thumb { background: #475569; border-radius: 4px; }
    ::-webkit-scrollbar-thumb:hover { background: #64748b; }

    .glass-panel {
      background: rgba(30, 41, 59, 0.7);
      backdrop-filter: blur(10px);
      border: 1px solid rgba(255, 255, 255, 0.05);
    }

    .table-container { max-height: 400px; overflow-y: auto; }
    th { position: sticky; top: 0; z-index: 10; }
  </style>
</head>
<body class="bg-slate-900 text-slate-300 font-sans antialiased min-h-screen pb-12">

  <header class="bg-slate-800 border-b border-slate-700 shadow-md sticky top-0 z-50">
    <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4 flex items-center justify-between">
      <div class="flex items-center gap-3">
        <div class="bg-indigo-500 text-white p-2 rounded-lg">
          <i class="fa-solid fa-shield-halved text-xl"></i>
        </div>
        <div>
          <h1 class="text-xl font-bold text-white tracking-tight">IDS Lab <span class="text-indigo-400">Admin Console</span></h1>
          <p class="text-xs text-slate-400">Intrusion Detection System Management</p>
        </div>
      </div>
      <div class="flex items-center gap-3">
        <a href="/dashboard/experiments" class="text-sm px-3 py-2 rounded-lg bg-slate-700 hover:bg-slate-600 text-white">
          Experiments Dashboard
        </a>
        <div class="flex items-center gap-2 text-sm">
          <span class="relative flex h-3 w-3">
            <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
            <span class="relative inline-flex rounded-full h-3 w-3 bg-emerald-500"></span>
          </span>
          <span class="text-emerald-400 font-medium">System Online</span>
        </div>
      </div>
    </div>
  </header>

  <main class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 mt-8 space-y-6">

    <div class="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4" id="summaryCards"></div>

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">

      <div class="glass-panel rounded-2xl p-6 shadow-lg">
        <h2 class="text-lg font-bold text-white mb-4 flex items-center gap-2">
          <i class="fa-solid fa-file-arrow-up text-indigo-400"></i> Upload PCAP
        </h2>
        <form id="uploadForm" class="space-y-4">
          <div>
            <label class="block text-sm font-medium text-slate-400 mb-1">Select .pcap file</label>
            <input type="file" name="file" accept=".pcap" required
                   class="block w-full text-sm text-slate-400
                          file:mr-4 file:py-2.5 file:px-4
                          file:rounded-lg file:border-0
                          file:text-sm file:font-semibold
                          file:bg-indigo-500 file:text-white
                          hover:file:bg-indigo-600 focus:outline-none bg-slate-800 rounded-lg border border-slate-700 cursor-pointer" />
          </div>
          <button type="submit" class="w-full bg-indigo-600 hover:bg-indigo-500 text-white font-semibold py-2.5 px-4 rounded-lg transition-all flex justify-center items-center gap-2">
            <i class="fa-solid fa-cloud-arrow-up"></i> Upload to /incoming
          </button>
        </form>
        <pre id="uploadResult" class="mt-4 text-xs text-slate-400 bg-slate-900 p-3 rounded-lg border border-slate-700 hidden overflow-x-auto"></pre>
      </div>

      <div class="glass-panel rounded-2xl p-6 shadow-lg">
        <h2 class="text-lg font-bold text-white mb-4 flex items-center gap-2">
          <i class="fa-solid fa-bolt text-yellow-400"></i> Run Review / Respond
        </h2>
        <form id="actionForm" class="space-y-4">
          <div class="grid grid-cols-2 gap-4">
            <div>
              <label class="block text-sm font-medium text-slate-400 mb-1">Inference ID</label>
              <input name="inference_id" type="number" required class="w-full bg-slate-900 border border-slate-700 rounded-lg p-2.5 text-white" placeholder="e.g. 12" />
            </div>
            <div>
              <label class="block text-sm font-medium text-slate-400 mb-1">Source IP</label>
              <input name="src_ip" required class="w-full bg-slate-900 border border-slate-700 rounded-lg p-2.5 text-white" placeholder="172.31.42.5" />
            </div>
            <div>
              <label class="block text-sm font-medium text-slate-400 mb-1">Action Type</label>
              <select name="action_type" class="w-full bg-slate-900 border border-slate-700 rounded-lg p-2.5 text-white">
                <option value="review">Review</option>
                <option value="respond">Respond</option>
              </select>
            </div>
            <div>
              <label class="block text-sm font-medium text-slate-400 mb-1">Target Host</label>
              <input name="target_host" value="target-01" class="w-full bg-slate-900 border border-slate-700 rounded-lg p-2.5 text-white" />
            </div>
          </div>
          <button type="submit" class="w-full bg-yellow-600 hover:bg-yellow-500 text-white font-semibold py-2.5 px-4 rounded-lg transition-all flex justify-center items-center gap-2">
            <i class="fa-solid fa-play"></i> Execute Playbook
          </button>
        </form>
        <pre id="actionResult" class="mt-4 text-xs text-slate-400 bg-slate-900 p-3 rounded-lg border border-slate-700 hidden overflow-x-auto"></pre>
      </div>
    </div>

    <div class="grid grid-cols-1 xl:grid-cols-2 gap-6">

      <div class="glass-panel rounded-2xl p-6 shadow-lg">
        <h2 class="text-lg font-bold text-white mb-4">Live Raw Events</h2>
        <div class="table-container rounded-lg border border-slate-700">
          <table class="w-full text-left text-sm text-slate-300 whitespace-nowrap">
            <thead class="bg-slate-800 text-slate-200 font-semibold border-b border-slate-700">
              <tr id="rawTableHead"></tr>
            </thead>
            <tbody id="rawTableBody" class="divide-y divide-slate-700/50"></tbody>
          </table>
        </div>
      </div>

      <div class="glass-panel rounded-2xl p-6 shadow-lg">
        <h2 class="text-lg font-bold text-white mb-4">Current Thresholds</h2>
        <div class="table-container rounded-lg border border-slate-700">
          <table class="w-full text-left text-sm text-slate-300 whitespace-nowrap">
            <thead class="bg-slate-800 text-slate-200 font-semibold border-b border-slate-700">
              <tr id="thresholdTableHead"></tr>
            </thead>
            <tbody id="thresholdTableBody" class="divide-y divide-slate-700/50"></tbody>
          </table>
        </div>
      </div>

      <div class="glass-panel rounded-2xl p-6 shadow-lg">
        <h2 class="text-lg font-bold text-white mb-4">Latest Inference Results</h2>
        <div class="table-container rounded-lg border border-slate-700">
          <table class="w-full text-left text-sm text-slate-300 whitespace-nowrap">
            <thead class="bg-slate-800 text-slate-200 font-semibold border-b border-slate-700">
              <tr id="infTableHead"></tr>
            </thead>
            <tbody id="infTableBody" class="divide-y divide-slate-700/50"></tbody>
          </table>
        </div>
      </div>

      <div class="glass-panel rounded-2xl p-6 shadow-lg">
        <h2 class="text-lg font-bold text-white mb-4">Latest Actions</h2>
        <div class="table-container rounded-lg border border-slate-700">
          <table class="w-full text-left text-sm text-slate-300 whitespace-nowrap">
            <thead class="bg-slate-800 text-slate-200 font-semibold border-b border-slate-700">
              <tr id="actionTableHead"></tr>
            </thead>
            <tbody id="actionTableBody" class="divide-y divide-slate-700/50"></tbody>
          </table>
        </div>
      </div>

    </div>
  </main>

  <script>
    async function loadDashboard() {
      try {
        const res = await fetch('/api/dashboard');
        const data = await res.json();

        renderSummary(data.summary);
        renderTable('rawTable', data.raw_events, ['id','created_at','source_type','source_host','event_type','message','pcap_file']);
        renderTable('thresholdTable', data.thresholds, ['id','created_at','metric_name','metric_value','threshold_value','context_json']);
        renderTable('infTable', data.inferences, ['id','created_at','pcap_file','src_ip','dst_ip','predicted_binary','binary_confidence','predicted_label','decision_level']);
        renderTable('actionTable', data.actions, ['id','created_at','inference_id','action_type','src_ip','target_host','playbook_name','status','return_code']);
      } catch (err) {
        console.error("Failed to fetch dashboard data:", err);
      }
    }

    function renderSummary(summary) {
      const latest = summary.latest_inference || {};

      const cardsData = [
        { label: 'Raw Events', value: summary.raw_events || 0 },
        { label: 'Inferences', value: summary.inference_results || 0 },
        { label: 'Actions', value: summary.actions || 0 },
        { label: 'Thresholds', value: summary.thresholds || 0 },
        { label: 'Latest Decision', value: latest.decision_level || 'n/a' },
        { label: 'Latest Label', value: latest.predicted_label || latest.predicted_binary || 'n/a' },
      ];

      document.getElementById('summaryCards').innerHTML = cardsData.map(c => `
        <div class="glass-panel rounded-xl p-4">
          <div class="text-sm text-slate-400">${c.label}</div>
          <div class="text-2xl font-bold text-white mt-2">${c.value}</div>
        </div>
      `).join('');
    }

    function renderTable(idPrefix, rows, columns) {
      const headEl = document.getElementById(idPrefix + 'Head');
      const bodyEl = document.getElementById(idPrefix + 'Body');

      if(!headEl || !bodyEl) return;

      headEl.innerHTML = columns.map(c => `<th class="p-3 uppercase text-xs tracking-wider">${c.replace(/_/g, ' ')}</th>`).join('');

      if (!rows || rows.length === 0) {
        bodyEl.innerHTML = `<tr><td colspan="${columns.length}" class="p-4 text-center text-slate-500 italic">No data available</td></tr>`;
        return;
      }

      let html = '';
      for (const row of rows) {
        html += '<tr class="hover:bg-slate-800/50 transition-colors">';
        html += columns.map(c => {
          let val = row[c] === null || row[c] === undefined ? '-' : String(row[c]);
          if (val.length > 40 && c !== 'message') val = val.substring(0, 40) + '...';
          return `<td class="p-3">${val}</td>`;
        }).join('');
        html += '</tr>';
      }
      bodyEl.innerHTML = html;
    }

    function showResult(elementId, data) {
      const el = document.getElementById(elementId);
      el.classList.remove('hidden');
      el.textContent = JSON.stringify(data, null, 2);
      setTimeout(() => el.classList.add('hidden'), 8000);
    }

    document.getElementById('uploadForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const form = new FormData(e.target);
      try {
        const res = await fetch('/api/upload-pcap', { method: 'POST', body: form });
        const data = await res.json();
        showResult('uploadResult', data);
        e.target.reset();
        loadDashboard();
      } catch (err) {
        showResult('uploadResult', { error: err.message });
      }
    });

    document.getElementById('actionForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const form = new FormData(e.target);
      try {
        const res = await fetch('/api/run-action', { method: 'POST', body: form });
        const data = await res.json();
        showResult('actionResult', data);
        loadDashboard();
      } catch (err) {
        showResult('actionResult', { error: err.message });
      }
    });

    loadDashboard();
    setInterval(loadDashboard, 5000);
  </script>
</body>
</html>
"""