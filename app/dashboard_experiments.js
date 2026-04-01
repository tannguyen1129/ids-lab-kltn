(() => {
  const API_BASE = window.API_BASE || "";

  const textOrDash = (value) => {
    if (value === null || value === undefined || value === "") return "-";
    return String(value);
  };

  const numOrDash = (value, digits = 3) => {
    if (value === null || value === undefined || value === "") return "-";
    const n = Number(value);
    return Number.isFinite(n) ? n.toFixed(digits) : String(value);
  };

  async function getJson(path) {
    const res = await fetch(`${API_BASE}${path}`);
    if (!res.ok) throw new Error(`HTTP ${res.status} for ${path}`);
    return res.json();
  }

  function setKpi(id, value) {
    document.getElementById(id).textContent = textOrDash(value);
  }

  function buildRunsTable(items) {
    const tbody = document.getElementById("runs-tbody");
    tbody.innerHTML = "";
    for (const item of items) {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${textOrDash(item.run_id)}</td>
        <td>${textOrDash(item.pcap_file)}</td>
        <td>${textOrDash(item.expected_label)}</td>
        <td>${textOrDash(item.predicted_label)}</td>
        <td>${numOrDash(item.binary_confidence, 4)}</td>
        <td>${textOrDash(item.threshold_level)}</td>
        <td>${textOrDash(item.decision)}</td>
        <td>${textOrDash(item.playbook_id)}</td>
        <td>${textOrDash(item.action_result)}</td>
        <td>${textOrDash(item.processing_stage)}</td>
        <td>${textOrDash(item.run_status)}</td>
      `;
      tbody.appendChild(tr);
    }
  }

  let charts = {};

  function destroyChart(name) {
    if (charts[name]) charts[name].destroy();
  }

  function buildCharts(chartsData) {
    destroyChart("runsByScenario");
    destroyChart("latencyByScenario");
    destroyChart("labelsDistribution");
    destroyChart("actionSuccess");

    charts.runsByScenario = new Chart(document.getElementById("chart-runs-by-scenario"), {
      type: "bar",
      data: {
        labels: chartsData.runs_by_scenario.map(x => x.scenario),
        datasets: [{ label: "Runs", data: chartsData.runs_by_scenario.map(x => x.total_runs) }]
      }
    });

    charts.latencyByScenario = new Chart(document.getElementById("chart-latency-by-scenario"), {
      type: "bar",
      data: {
        labels: chartsData.latency_by_scenario.map(x => x.scenario),
        datasets: [
          { label: "Avg Detect", data: chartsData.latency_by_scenario.map(x => x.avg_detection_latency_sec) },
          { label: "Avg E2E", data: chartsData.latency_by_scenario.map(x => x.avg_end_to_end_latency_sec) }
        ]
      }
    });

    charts.labelsDistribution = new Chart(document.getElementById("chart-labels-distribution"), {
      type: "pie",
      data: {
        labels: chartsData.labels_distribution.map(x => x.predicted_label),
        datasets: [{ data: chartsData.labels_distribution.map(x => x.total) }]
      }
    });

    charts.actionSuccess = new Chart(document.getElementById("chart-action-success"), {
      type: "bar",
      data: {
        labels: chartsData.action_success.map(x => x.action),
        datasets: [
          { label: "Total", data: chartsData.action_success.map(x => x.total) },
          { label: "Success", data: chartsData.action_success.map(x => x.success) }
        ]
      }
    });
  }

  async function refresh() {
    const [summary, runs, chartsData] = await Promise.all([
      getJson("/api/experiments/summary"),
      getJson("/api/experiments/runs?limit=100"),
      getJson("/api/experiments/charts"),
    ]);

    const items = runs.items || [];
    const attackRuns = items.filter(x => (x.predicted_binary || "").toLowerCase() === "attack").length;
    const benignRuns = items.filter(x => (x.predicted_binary || "").toLowerCase() === "benign").length;
    const autoResp = items.filter(x => (x.threshold_level || "") === "T3").length;
    const actionSuccess = items.filter(x => (x.action_result || "").toLowerCase() === "success").length;
    const actionFailed = items.filter(x => (x.action_result || "").toLowerCase() === "failed").length;

    setKpi("kpi-total-runs", summary.total_runs ?? items.length);
    setKpi("kpi-benign-runs", benignRuns);
    setKpi("kpi-attack-runs", attackRuns);
    setKpi("kpi-auto-response", autoResp);
    setKpi("kpi-action-success", actionSuccess);
    setKpi("kpi-action-failed", actionFailed);

    buildRunsTable(items);
    buildCharts(chartsData);
  }

  refresh();
  setInterval(refresh, 10000);
})();
