import sqlite3
import json
from flask import Flask, render_template_string
from detector import get_recent_detections, DB_PATH

app = Flask(__name__)

# HTML template — everything in one file
TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Linux Anomaly Detector</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>  #prepared cdn link open
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }

    body {
      font-family: 'Segoe UI', sans-serif; #font
      background: #0d1117;
      color: #c9d1d9;
      min-height: 100vh;
    } 

    header {
      background: #161b22;
      border-bottom: 1px solid #30363d;
      padding: 16px 32px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    header h1 {
      font-size: 20px;
      color: #58a6ff;
      font-weight: 600;
    }

    .status-dot {
      width: 10px; height: 10px;
      border-radius: 50%;
      background: #3fb950;
      display: inline-block;
      margin-right: 8px;
      animation: pulse 2s infinite;
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; }
      50%       { opacity: 0.4; }
    }

    .live-badge {
      font-size: 13px;
      color: #3fb950;
    }

    .container {
      max-width: 1200px;
      margin: 0 auto;
      padding: 24px 32px;
    }

    /* ── Stat cards ── */
    .cards {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 16px;
      margin-bottom: 28px;
    }

    .card {
      background: #161b22;
      border: 1px solid #30363d;
      border-radius: 10px;
      padding: 20px;
    }

    .card .label {
      font-size: 12px;
      color: #8b949e;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      margin-bottom: 8px;
    }

    .card .value {
      font-size: 32px;
      font-weight: 700;
      color: #f0f6fc;
    }

    .card.danger  .value { color: #f85149; }
    .card.success .value { color: #3fb950; }
    .card.warn    .value { color: #d29922; }
    .card.info    .value { color: #58a6ff; }

    /* ── Chart ── */
    .chart-box {
      background: #161b22;
      border: 1px solid #30363d;
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 28px;
    }

    .chart-box h2 {
      font-size: 14px;
      color: #8b949e;
      margin-bottom: 16px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }

    /* ── Table ── */
    .table-box {
      background: #161b22;
      border: 1px solid #30363d;
      border-radius: 10px;
      padding: 20px;
    }

    .table-box h2 {
      font-size: 14px;
      color: #8b949e;
      margin-bottom: 16px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }

    th {
      text-align: left;
      padding: 10px 12px;
      color: #8b949e;
      border-bottom: 1px solid #30363d;
      font-weight: 500;
    }

    td {
      padding: 10px 12px;
      border-bottom: 1px solid #21262d;
    }

    tr:last-child td { border-bottom: none; }

    tr:hover td { background: #1c2128; }

    .badge {
      display: inline-block;
      padding: 3px 10px;
      border-radius: 20px;
      font-size: 11px;
      font-weight: 600;
    }

    .badge.anomaly {
      background: rgba(248, 81, 73, 0.15);
      color: #f85149;
      border: 1px solid rgba(248, 81, 73, 0.3);
    }

    .badge.normal {
      background: rgba(63, 185, 80, 0.15);
      color: #3fb950;
      border: 1px solid rgba(63, 185, 80, 0.3);
    }

    .refresh-note {
      text-align: center;
      font-size: 12px;
      color: #484f58;
      margin-top: 24px;
    }
  </style>
</head>
<body>

<header>
  <h1>🛡️ Linux Anomaly Detector</h1>
  <span class="live-badge">
    <span class="status-dot"></span>Live — refreshes every 30s
  </span>
</header>

<div class="container">

  <!-- ── Stat Cards ── -->
  <div class="cards">
    <div class="card info">
      <div class="label">Total Checks</div>
      <div class="value">{{ total }}</div>
    </div>
    <div class="card danger">
      <div class="label">Anomalies</div>
      <div class="value">{{ anomalies }}</div>
    </div>
    <div class="card success">
      <div class="label">Normal</div>
      <div class="value">{{ normal }}</div>
    </div>
    <div class="card warn">
      <div class="label">Anomaly Rate</div>
      <div class="value">{{ rate }}%</div>
    </div>
  </div>

  <!-- ── Anomaly Score Chart ── -->
  <div class="chart-box">
    <h2>Anomaly Score Over Time</h2>
    <canvas id="scoreChart" height="80"></canvas>
  </div>

  <!-- ── Recent Events Table ── -->
  <div class="table-box">
    <h2>Recent Detections</h2>
    <table>
      <thead>
        <tr>
          <th>Time</th>
          <th>Status</th>
          <th>Score</th>
          <th>Failed SSH</th>
          <th>Sudo</th>
          <th>New Ports</th>
          <th>CPU Max</th>
          <th>Events</th>
        </tr>
      </thead>
      <tbody>
        {% for row in rows %}
        <tr>
          <td>{{ row.timestamp[:19] }}</td>
          <td>
            {% if row.is_anomaly %}
              <span class="badge anomaly">🚨 Anomaly</span>
            {% else %}
              <span class="badge normal">✅ Normal</span>
            {% endif %}
          </td>
          <td style="color: {% if row.is_anomaly %}#f85149{% else %}#3fb950{% endif %}">
            {{ "%.4f"|format(row.anomaly_score) }}
          </td>
          <td>{{ row.failed_ssh|int }}</td>
          <td>{{ row.sudo_count|int }}</td>
          <td>{{ row.new_open_ports|int }}</td>
          <td>{{ "%.1f"|format(row.cpu_max) }}%</td>
          <td>{{ row.total_events|int }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>

  <p class="refresh-note">Page auto-refreshes every 30 seconds</p>
</div>

<!-- ── Chart.js script ── -->
<script>
  const labels  = {{ timestamps | tojson }};
  const scores  = {{ scores     | tojson }};
  const colors  = scores.map(s => s < -0.02 ? '#f85149' : '#3fb950');

  const ctx = document.getElementById('scoreChart').getContext('2d');
  new Chart(ctx, {
    type: 'line',
    data: {
      labels: labels,
      datasets: [{
        label: 'Anomaly Score',
        data: scores,
        borderColor: '#58a6ff',
        backgroundColor: 'rgba(88,166,255,0.08)',
        pointBackgroundColor: colors,
        pointRadius: 5,
        pointHoverRadius: 7,
        tension: 0.3,
        fill: true,
      }]
    },
    options: {
      responsive: true,
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            label: ctx => `Score: ${ctx.parsed.y.toFixed(4)}`
          }
        }
      },
      scales: {
        x: {
          ticks: { color: '#8b949e', maxTicksLimit: 10 },
          grid:  { color: '#21262d' }
        },
        y: {
          ticks: { color: '#8b949e' },
          grid:  { color: '#21262d' },
          suggestedMin: -0.1,
          suggestedMax:  0.2,
        }
      }
    }
  });

  // Auto-refresh every 30 seconds
  setTimeout(() => location.reload(), 30000);
</script>

</body>
</html>
"""

@app.route("/")
def index():
    rows = get_recent_detections(limit=50)

    total     = len(rows)
    anomalies = sum(1 for r in rows if r["is_anomaly"])
    normal    = total - anomalies
    rate      = round(100 * anomalies / total, 1) if total > 0 else 0

    # Chart data — oldest first
    chart_rows = list(reversed(rows))
    timestamps = [r["timestamp"][11:19] for r in chart_rows]
    scores     = [round(r["anomaly_score"], 4) for r in chart_rows]

    return render_template_string(
        TEMPLATE,
        rows=rows,
        total=total,
        anomalies=anomalies,
        normal=normal,
        rate=rate,
        timestamps=timestamps,
        scores=scores,
    )

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)