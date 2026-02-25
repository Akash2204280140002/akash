const threats = [
  {
    id: "TH-4412",
    title: "Suspicious PowerShell execution chain",
    severity: "Critical",
    source: "Endpoint Telemetry",
    asset: "FIN-WS-024",
    status: "Active",
    lastSeen: "18s ago",
  },
  {
    id: "TH-4413",
    title: "Impossible travel login detected",
    severity: "High",
    source: "Identity Provider",
    asset: "user: j.wright",
    status: "Investigating",
    lastSeen: "2m ago",
  },
  {
    id: "TH-4414",
    title: "Outbound beaconing to known C2",
    severity: "Critical",
    source: "Network Sensor",
    asset: "HR-SRV-11",
    status: "Active",
    lastSeen: "33s ago",
  },
  {
    id: "TH-4415",
    title: "New persistence via scheduled task",
    severity: "High",
    source: "EDR Agent",
    asset: "OPS-LT-09",
    status: "Investigating",
    lastSeen: "5m ago",
  },
  {
    id: "TH-4416",
    title: "Abnormal DNS tunneling behavior",
    severity: "Medium",
    source: "DNS Analytics",
    asset: "ENG-WS-210",
    status: "Monitoring",
    lastSeen: "9m ago",
  },
  {
    id: "TH-4417",
    title: "Cloud key used from anomalous ASN",
    severity: "High",
    source: "CloudTrail",
    asset: "AWS Prod Account",
    status: "Active",
    lastSeen: "1m ago",
  },
  {
    id: "TH-4418",
    title: "Unapproved binary hash execution",
    severity: "Medium",
    source: "Application Control",
    asset: "PRD-APP-03",
    status: "Monitoring",
    lastSeen: "12m ago",
  },
];

const agents = [
  {
    name: "Sentinel Scout",
    focus: "Perimeter and endpoint triage",
    state: "online",
  },
  {
    name: "Trace Hunter",
    focus: "Behavioral anomaly correlation",
    state: "busy",
  },
  {
    name: "IOC Mapper",
    focus: "Threat intel enrichment",
    state: "online",
  },
  {
    name: "Containment Orchestrator",
    focus: "Host isolation and policy push",
    state: "online",
  },
];

const incidents = [
  {
    caseId: "INC-9001",
    threat: "Ransomware staging behavior",
    asset: "FIN-WS-024",
    owner: "Unassigned",
    status: "Pending",
  },
  {
    caseId: "INC-9002",
    threat: "C2 callback over HTTPS",
    asset: "HR-SRV-11",
    owner: "Agent Trace Hunter",
    status: "Investigating",
  },
  {
    caseId: "INC-9003",
    threat: "Credential abuse in cloud tenant",
    asset: "AWS Prod Account",
    owner: "SOC Tier-2",
    status: "Pending",
  },
  {
    caseId: "INC-9004",
    threat: "Lateral movement attempt via SMB",
    asset: "ENG-WS-210",
    owner: "Agent Sentinel Scout",
    status: "Contained",
  },
];

const threatTemplates = [
  {
    title: "Potential LSASS memory dump activity",
    severity: "Critical",
    source: "EDR Agent",
    asset: "ACC-WS-17",
  },
  {
    title: "Shadow admin role assignment in cloud IAM",
    severity: "High",
    source: "Cloud Audit",
    asset: "Azure Tenant",
  },
  {
    title: "Macro-based downloader observed",
    severity: "Medium",
    source: "Email Gateway",
    asset: "MKT-LT-03",
  },
  {
    title: "Excessive failed Kerberos requests",
    severity: "Low",
    source: "Directory Sensor",
    asset: "DC-02",
  },
];

const huntPlaybooks = [
  "event_type:process_start AND parent_process:*winword* AND command_line:*powershell*",
  "network.direction:outbound AND dst.reputation:malicious AND bytes_out > 500000",
  "auth.result:success AND geo_distance_km > 5000 AND time_window < 45m",
];

const severityWeight = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

const severitySelect = document.getElementById("severitySelect");
const threatList = document.getElementById("threatList");
const agentGrid = document.getElementById("agentGrid");
const incidentTableBody = document.getElementById("incidentTableBody");
const incidentCounter = document.getElementById("incidentCounter");
const commandLog = document.getElementById("commandLog");
const huntForm = document.getElementById("huntForm");
const huntQuery = document.getElementById("huntQuery");
const huntResults = document.getElementById("huntResults");
const simulateBtn = document.getElementById("simulateBtn");
const orchestrateBtn = document.getElementById("orchestrateBtn");
const loadPlaybookBtn = document.getElementById("loadPlaybookBtn");

const kpiThreats = document.getElementById("kpiThreats");
const kpiInvestigations = document.getElementById("kpiInvestigations");
const kpiActions = document.getElementById("kpiActions");
const kpiMttr = document.getElementById("kpiMttr");

let actionCounter = 164;
let mttr = 11;

function randomInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function randomPick(list) {
  return list[Math.floor(Math.random() * list.length)];
}

function timestamp() {
  return new Date().toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function log(message) {
  const li = document.createElement("li");
  li.textContent = `[${timestamp()}] ${message}`;
  commandLog.prepend(li);

  while (commandLog.children.length > 30) {
    commandLog.removeChild(commandLog.lastChild);
  }
}

function sortThreatsBySeverity(list) {
  return [...list].sort((a, b) => severityWeight[b.severity] - severityWeight[a.severity]);
}

function renderThreats() {
  const selectedSeverity = severitySelect.value;
  const filtered = sortThreatsBySeverity(threats).filter((item) => {
    return selectedSeverity === "all" || item.severity === selectedSeverity;
  });

  threatList.innerHTML = "";
  filtered.forEach((threat) => {
    const row = document.createElement("article");
    row.className = "threat-row";

    const header = document.createElement("header");
    const title = document.createElement("h4");
    title.className = "threat-title";
    title.textContent = `${threat.id} - ${threat.title}`;

    const badge = document.createElement("span");
    badge.className = `badge ${threat.severity}`;
    badge.textContent = threat.severity;

    header.append(title, badge);

    const meta = document.createElement("p");
    meta.className = "threat-meta";
    meta.textContent = `${threat.source} | ${threat.asset} | ${threat.status} | Last seen ${threat.lastSeen}`;

    row.append(header, meta);
    threatList.appendChild(row);
  });
}

function renderAgents() {
  agentGrid.innerHTML = "";

  agents.forEach((agent) => {
    const card = document.createElement("article");
    card.className = "agent-card";

    const header = document.createElement("header");
    const name = document.createElement("h4");
    name.textContent = agent.name;

    const state = document.createElement("span");
    state.className = `agent-state ${agent.state}`;
    state.title = agent.state;

    header.append(name, state);

    const info = document.createElement("p");
    info.textContent = `${agent.focus} (${agent.state})`;
    card.append(header, info);
    agentGrid.appendChild(card);
  });
}

function renderIncidents() {
  incidentTableBody.innerHTML = "";

  incidents.forEach((incident) => {
    const row = document.createElement("tr");

    const actionLabel =
      incident.status === "Pending"
        ? "Assign Agent"
        : incident.status === "Investigating"
          ? "Contain"
          : "Review";

    row.innerHTML = `
      <td>${incident.caseId}</td>
      <td>${incident.threat}</td>
      <td>${incident.asset}</td>
      <td>${incident.owner}</td>
      <td>${incident.status}</td>
      <td>
        <button type="button" data-case="${incident.caseId}" data-action="${actionLabel}">
          ${actionLabel}
        </button>
      </td>
    `;

    incidentTableBody.appendChild(row);
  });

  const pendingCount = incidents.filter((incident) => incident.status !== "Contained").length;
  incidentCounter.textContent = `${pendingCount} pending`;
}

function renderKpis() {
  const highPriority = threats.filter(
    (threat) => threat.severity === "Critical" || threat.severity === "High",
  ).length;
  const investigations = incidents.filter((incident) => incident.status === "Investigating").length;

  kpiThreats.textContent = String(highPriority);
  kpiInvestigations.textContent = String(investigations + 9);
  kpiActions.textContent = String(actionCounter);
  kpiMttr.textContent = `${mttr}m`;
}

function simulateThreat() {
  const template = randomPick(threatTemplates);
  const newThreat = {
    id: `TH-${randomInt(5000, 9999)}`,
    title: template.title,
    severity: template.severity,
    source: template.source,
    asset: template.asset,
    status: "Active",
    lastSeen: "just now",
  };

  threats.unshift(newThreat);
  actionCounter += randomInt(1, 4);
  mttr = Math.max(6, mttr - 1);

  log(`New ${newThreat.severity} threat ingested: ${newThreat.id} on ${newThreat.asset}.`);
  renderThreats();
  renderKpis();
}

function orchestrateContainment() {
  const openIncidents = incidents.filter((incident) => incident.status !== "Contained");
  if (openIncidents.length === 0) {
    log("No open incidents to contain. Swarm remains on proactive hunting.");
    return;
  }

  openIncidents.forEach((incident) => {
    incident.status = "Contained";
    incident.owner = "Agent Containment Orchestrator";
  });

  agents.forEach((agent) => {
    agent.state = "online";
  });
  actionCounter += openIncidents.length * 2;
  mttr = Math.max(4, mttr - 2);

  log(`Containment playbook executed on ${openIncidents.length} incident(s).`);
  renderIncidents();
  renderAgents();
  renderKpis();
}

function runHunt(query) {
  const clean = query.trim();
  if (!clean) {
    log("Hunt query rejected: no search criteria provided.");
    return;
  }

  huntResults.innerHTML = "";
  const matches = randomInt(1, 4);

  for (let i = 0; i < matches; i += 1) {
    const threat = randomPick(threats);
    const li = document.createElement("li");
    li.textContent = `Match ${i + 1}: ${threat.id} on ${threat.asset} | ${threat.title}`;
    huntResults.appendChild(li);
  }

  actionCounter += matches;
  log(`Hunt completed with ${matches} match(es): ${clean}`);
  renderKpis();
}

severitySelect.addEventListener("change", renderThreats);

huntForm.addEventListener("submit", (event) => {
  event.preventDefault();
  runHunt(huntQuery.value);
});

loadPlaybookBtn.addEventListener("click", () => {
  huntQuery.value = randomPick(huntPlaybooks);
  log("Threat-hunting playbook loaded into workspace.");
});

simulateBtn.addEventListener("click", simulateThreat);
orchestrateBtn.addEventListener("click", orchestrateContainment);

incidentTableBody.addEventListener("click", (event) => {
  const target = event.target;
  if (!(target instanceof HTMLButtonElement)) {
    return;
  }

  const caseId = target.dataset.case;
  const action = target.dataset.action;
  const incident = incidents.find((item) => item.caseId === caseId);

  if (!incident) {
    return;
  }

  if (action === "Assign Agent") {
    incident.owner = "Agent Trace Hunter";
    incident.status = "Investigating";
    log(`Incident ${caseId} assigned to Trace Hunter.`);
  } else if (action === "Contain") {
    incident.owner = "Agent Containment Orchestrator";
    incident.status = "Contained";
    log(`Incident ${caseId} moved to contained state.`);
  } else {
    log(`Incident ${caseId} reviewed for post-incident audit.`);
  }

  actionCounter += 1;
  renderIncidents();
  renderKpis();
});

renderThreats();
renderAgents();
renderIncidents();
renderKpis();
log("AegisOps mission control initialized.");
