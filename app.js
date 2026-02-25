const threatSeries = [31, 35, 29, 42, 57, 51, 63, 59, 67, 72, 61, 76, 82, 69, 64, 58, 74, 80, 77, 85, 79, 66, 55, 48];

const alerts = [
  {
    time: "09:31",
    alert: "Potential credential dumping on FIN-SRV-22",
    source: "EDR + Sysmon",
    mitre: "T1003",
    severity: "critical",
    confidence: "98%"
  },
  {
    time: "09:17",
    alert: "Suspicious OAuth token abuse pattern",
    source: "Identity",
    mitre: "T1528",
    severity: "high",
    confidence: "94%"
  },
  {
    time: "09:09",
    alert: "PowerShell obfuscation from Office parent",
    source: "Endpoint",
    mitre: "T1059.001",
    severity: "critical",
    confidence: "96%"
  },
  {
    time: "08:54",
    alert: "Unusual DNS beaconing cadence detected",
    source: "DNS Analytics",
    mitre: "T1071.004",
    severity: "high",
    confidence: "91%"
  },
  {
    time: "08:41",
    alert: "Container escape attempt in prod cluster",
    source: "Kubernetes",
    mitre: "T1611",
    severity: "medium",
    confidence: "83%"
  },
  {
    time: "08:29",
    alert: "Lateral SMB scanning from non-admin host",
    source: "NDR",
    mitre: "T1021.002",
    severity: "high",
    confidence: "89%"
  }
];

const liveEvents = [
  "Threat intel agent linked IOC to active ransomware affiliate infrastructure.",
  "Exposure analysis agent flagged misconfigured IAM role in cloud production account.",
  "Correlation agent associated suspicious login with impossible travel pattern.",
  "Telemetry collector agent ingested 3.1M new endpoint events in last 5 minutes.",
  "Response recommendation agent drafted host isolation + credential reset plan."
];

const severityRank = {
  critical: 0,
  high: 1,
  medium: 2
};

const alertsTable = document.getElementById("alertsTable");
const filterButtons = Array.from(document.querySelectorAll(".filter-btn"));
const liveFeed = document.getElementById("liveFeed");
const runHuntBtn = document.getElementById("runHuntBtn");
const environmentSelect = document.getElementById("environmentSelect");
const updatedAt = document.getElementById("updatedAt");
const toast = document.getElementById("toast");

let activeFilter = "all";
let feedCursor = 0;
let toastTimer;

function renderAlerts() {
  const visibleAlerts = alerts
    .filter((item) => activeFilter === "all" || item.severity === activeFilter)
    .sort((a, b) => severityRank[a.severity] - severityRank[b.severity]);

  alertsTable.innerHTML = visibleAlerts
    .map(
      (item) => `
      <tr>
        <td>${item.time}</td>
        <td>${item.alert}</td>
        <td>${item.source}</td>
        <td>${item.mitre}</td>
        <td><span class="severity ${item.severity}">${item.severity.toUpperCase()}</span></td>
        <td>${item.confidence}</td>
      </tr>
    `
    )
    .join("");
}

function renderLiveFeed(initialItems = 4) {
  const items = [];
  for (let i = 0; i < initialItems; i += 1) {
    const message = liveEvents[(feedCursor + i) % liveEvents.length];
    items.push(`<li class="feed-item"><p>${message}</p><span>Agent runtime update</span></li>`);
  }
  feedCursor = (feedCursor + initialItems) % liveEvents.length;
  liveFeed.innerHTML = items.join("");
}

function appendLiveEvent() {
  const message = liveEvents[feedCursor];
  feedCursor = (feedCursor + 1) % liveEvents.length;

  const item = document.createElement("li");
  item.className = "feed-item";
  item.innerHTML = `<p>${message}</p><span>Agent runtime update</span>`;
  liveFeed.prepend(item);

  while (liveFeed.childElementCount > 4) {
    liveFeed.lastElementChild?.remove();
  }
}

function drawThreatChart() {
  const canvas = document.getElementById("threatChart");
  if (!(canvas instanceof HTMLCanvasElement)) {
    return;
  }

  const context = canvas.getContext("2d");
  if (!context) {
    return;
  }

  const dpr = window.devicePixelRatio || 1;
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  canvas.width = width * dpr;
  canvas.height = height * dpr;
  context.scale(dpr, dpr);

  const paddingX = 28;
  const paddingY = 22;
  const chartWidth = width - paddingX * 2;
  const chartHeight = height - paddingY * 2;

  const maxVal = Math.max(...threatSeries) + 8;
  const minVal = Math.min(...threatSeries) - 6;

  context.clearRect(0, 0, width, height);

  context.strokeStyle = "rgba(106, 130, 166, 0.35)";
  context.lineWidth = 1;
  for (let i = 0; i <= 4; i += 1) {
    const y = paddingY + (chartHeight / 4) * i;
    context.beginPath();
    context.moveTo(paddingX, y);
    context.lineTo(paddingX + chartWidth, y);
    context.stroke();
  }

  const points = threatSeries.map((value, index) => {
    const x = paddingX + (index / (threatSeries.length - 1)) * chartWidth;
    const y = paddingY + ((maxVal - value) / (maxVal - minVal)) * chartHeight;
    return { x, y };
  });

  const areaGradient = context.createLinearGradient(0, paddingY, 0, paddingY + chartHeight);
  areaGradient.addColorStop(0, "rgba(127, 140, 255, 0.30)");
  areaGradient.addColorStop(1, "rgba(127, 140, 255, 0)");

  context.beginPath();
  context.moveTo(points[0].x, paddingY + chartHeight);
  points.forEach((point) => context.lineTo(point.x, point.y));
  context.lineTo(points[points.length - 1].x, paddingY + chartHeight);
  context.closePath();
  context.fillStyle = areaGradient;
  context.fill();

  context.beginPath();
  points.forEach((point, index) => {
    if (index === 0) {
      context.moveTo(point.x, point.y);
      return;
    }
    context.lineTo(point.x, point.y);
  });
  context.strokeStyle = "#3ec6ff";
  context.lineWidth = 2.5;
  context.stroke();

  const lastPoint = points[points.length - 1];
  context.beginPath();
  context.arc(lastPoint.x, lastPoint.y, 5, 0, Math.PI * 2);
  context.fillStyle = "#53ebd1";
  context.fill();
}

function formatTimestamp() {
  return new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function setUpdatedTime() {
  updatedAt.textContent = `Updated ${formatTimestamp()}`;
}

function showToast(message) {
  if (toastTimer) {
    window.clearTimeout(toastTimer);
  }
  toast.textContent = message;
  toast.classList.add("show");
  toastTimer = window.setTimeout(() => toast.classList.remove("show"), 2600);
}

filterButtons.forEach((button) => {
  button.addEventListener("click", () => {
    filterButtons.forEach((btn) => btn.classList.remove("active"));
    button.classList.add("active");
    activeFilter = button.dataset.filter || "all";
    renderAlerts();
  });
});

runHuntBtn.addEventListener("click", () => {
  const selectedEnvironment = environmentSelect.value;
  setUpdatedTime();
  appendLiveEvent();
  showToast(`Autonomous hunt started for ${selectedEnvironment}.`);
});

window.addEventListener("resize", drawThreatChart);

renderAlerts();
renderLiveFeed();
drawThreatChart();
setUpdatedTime();

window.setInterval(() => {
  appendLiveEvent();
  setUpdatedTime();
}, 7000);
