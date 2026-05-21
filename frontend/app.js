const agentTypeEl = document.getElementById("agentType");
const inputTypeEl = document.getElementById("inputType");
const payloadEl = document.getElementById("payload");
const payloadLabelEl = document.getElementById("payloadLabel");
const payloadHintEl = document.getElementById("payloadHint");
const pageTitleEl = document.getElementById("pageTitle");
const pageSubtitleEl = document.getElementById("pageSubtitle");
const agentBadgeEl = document.getElementById("agentBadge");
const button = document.getElementById("scanBtn");
const statusEl = document.getElementById("status");
const resultsEl = document.getElementById("results");
const resultsTitleEl = document.getElementById("resultsTitle");
const findingsTitleEl = document.getElementById("findingsTitle");
const verdictEl = document.getElementById("verdict");
const detectionsEl = document.getElementById("detections");

const AGENTS = {
  phishguard: {
    idLabel: "Agent 01",
    title: "PhishGuard",
    subtitle: "Real-time phishing triage for URLs and emails.",
    endpoint: "/api/v1/phishguard/scan",
    buttonLabel: "Scan with PhishGuard",
    payloadLabel: "Paste URL or raw email",
    payloadHint: "Tip: provide full headers/body when checking suspicious emails.",
    placeholder: "https://example.com/login",
    supportsInputType: true,
    buildBody: (content) => ({ input_type: inputTypeEl.value, content }),
    validateMessage: "Please paste a URL or email first.",
    resultsTitle: "Phishing Verdict",
    findingsTitle: "Phishing Signals",
    verdictLabel: "Threat Assessment",
  },
  vulnscan: {
    idLabel: "Agent 02",
    title: "VulnScan",
    subtitle: "Automated website vulnerability scanning for quick hardening checks.",
    endpoint: "/api/v1/vulnscan/scan",
    buttonLabel: "Scan with VulnScan",
    payloadLabel: "Paste website URL",
    payloadHint: "Tip: use a publicly reachable URL for better coverage.",
    placeholder: "https://example.com",
    supportsInputType: false,
    buildBody: (content) => ({ target_url: content }),
    validateMessage: "Please paste a website URL first.",
    resultsTitle: "Vulnerability Verdict",
    findingsTitle: "Vulnerability Findings",
    verdictLabel: "Risk Assessment",
  },
};

function getActiveAgentConfig() {
  return AGENTS[agentTypeEl.value] || AGENTS.phishguard;
}

function syncAgentUI() {
  const agent = getActiveAgentConfig();
  document.title = `${agent.title} | Cybersecurity Agents`;
  pageTitleEl.textContent = agent.title;
  pageSubtitleEl.textContent = agent.subtitle;
  agentBadgeEl.textContent = agent.idLabel;

  button.textContent = agent.buttonLabel;
  payloadLabelEl.textContent = agent.payloadLabel;
  payloadHintEl.textContent = agent.payloadHint;
  payloadEl.placeholder = agent.placeholder;
  resultsTitleEl.textContent = agent.resultsTitle;
  findingsTitleEl.textContent = agent.findingsTitle;

  inputTypeEl.disabled = !agent.supportsInputType;
  if (!agent.supportsInputType) {
    inputTypeEl.value = "url";
  }

  statusEl.textContent = "";
  resultsEl.classList.add("hidden");
}

async function scan() {
  const agent = getActiveAgentConfig();
  const content = payloadEl.value.trim();
  if (!content) {
    statusEl.textContent = agent.validateMessage;
    return;
  }

  button.disabled = true;
  statusEl.textContent = `Running ${agent.title}...`;
  resultsEl.classList.add("hidden");

  try {
    const response = await fetch(agent.endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(agent.buildBody(content)),
    });
    if (!response.ok) {
      throw new Error(`Server responded with ${response.status}`);
    }
    const data = await response.json();
    renderResults(data, agent);
    statusEl.textContent = `${agent.title} scan completed.`;
  } catch (error) {
    console.error(error);
    statusEl.textContent = `Scan failed: ${error.message}`;
  } finally {
    button.disabled = false;
  }
}

function renderResults(data, agent) {
  resultsEl.classList.remove("hidden");
  verdictEl.innerHTML = `
    <div class="verdict-block">
      <h3>${agent.verdictLabel}: ${data.verdict.verdict}</h3>
      <p>${data.verdict.explanation}</p>
    </div>
  `;
  detectionsEl.innerHTML = "";
  data.detections.forEach((det) => {
    const li = document.createElement("li");
    li.className = `detection-item ${det.status}`;
    li.innerHTML = `
      <div>
        <strong>${det.name}</strong>
        <span class="badge ${det.status}">${det.status}</span>
      </div>
      <p>${det.details}</p>
    `;
    detectionsEl.appendChild(li);
  });
}

agentTypeEl.addEventListener("change", syncAgentUI);
button.addEventListener("click", scan);
syncAgentUI();
