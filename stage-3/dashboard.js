"use strict";

const form = document.querySelector("#access-form");
const tokenInput = document.querySelector("#ops-token");
const refresh = document.querySelector('[data-testid="dashboard-refresh"]');
const authError = document.querySelector('[data-testid="dashboard-error"]');
const connectionError = document.querySelector("#connection-error");
const status = document.querySelector("#dashboard-status");
const fleet = document.querySelector("#fleet");
const ecosystem = document.querySelector("#ecosystem");
const exposureRows = document.querySelector('[data-testid="exposures"]');
const table = document.querySelector("#exposure-table");
const empty = document.querySelector("#empty-exposures");
const exposureCount = document.querySelector("#exposure-count");
const summaries = new Map([
  ["day", "summary-day"],
  ["open_exposures", "summary-open-exposures"],
  ["overdue", "summary-overdue"],
  ["exploited_open", "summary-exploited-open"],
  ["risk", "summary-risk"],
].map(([field, testId]) => [field, document.querySelector(`[data-testid="${testId}"]`)]));

let activeToken = null;
let currentRequest = null;

class RequestError extends Error {
  constructor(statusCode) {
    super(`Fleet request failed with HTTP ${statusCode}`);
    this.statusCode = statusCode;
  }
}

async function read(path, token, signal) {
  const response = await fetch(path, {
    headers: { Authorization: `Bearer ${token}` },
    cache: "no-store",
    signal,
  });
  if (!response.ok) {
    throw new RequestError(response.status);
  }
  const body = await response.text();
  return JSON.parse(body, (_key, value, context) =>
    typeof value === "number" ? (context?.source ?? String(value)) : value);
}

function clearFleet() {
  fleet.hidden = true;
  exposureRows.replaceChildren();
  for (const field of summaries.values()) {
    field.textContent = "";
  }
}

function cell(row, label, value, testId, className) {
  const node = document.createElement("td");
  node.dataset.label = label;
  if (testId) node.dataset.testid = testId;
  if (className) node.className = className;
  node.textContent = value;
  row.append(node);
  return node;
}

function displayExposures(data) {
  const fragment = document.createDocumentFragment();
  for (const exposure of data.exposures) {
    const testId = `exposure-${exposure.deployment_id}/${exposure.advisory_id}`;
    const row = document.createElement("tr");
    row.dataset.testid = testId;
    cell(row, "Deployment", exposure.deployment_id, null, "code");
    cell(row, "Advisory", exposure.advisory_id, null, "code");
    cell(row, "Package", `${exposure.ecosystem} ${exposure.package}`, `${testId}-package`);
    cell(row, "Version", exposure.version, `${testId}-version`, "code");
    cell(row, "Fix by day", exposure.fix_by, `${testId}-due`, "code");
    const state = exposure.exploited ? "exploited" : exposure.overdue ? "overdue" : "open";
    const container = cell(row, "State", "", `${testId}-state`);
    const badge = document.createElement("span");
    badge.className = `tag tag-${state}`;
    badge.textContent = state;
    container.append(badge);
    fragment.append(row);
  }
  exposureRows.replaceChildren(fragment);
  const count = data.exposures.length;
  empty.textContent = ecosystem.value ? "No open exposures in this ecosystem." : "No open exposures in the fleet.";
  empty.hidden = count !== 0;
  table.hidden = count === 0;
  exposureCount.textContent = count
    ? `Showing ${data.has_more ? "the first " : ""}${count} ${count === 1 ? "exposure" : "exposures"}`
    : "";
}

async function loadFleet(token, mode) {
  currentRequest?.abort();
  const request = new AbortController();
  currentRequest = request;
  authError.hidden = true;
  connectionError.hidden = true;
  refresh.disabled = true;
  if (mode === "open") {
    activeToken = null;
    clearFleet();
  }
  if (mode === "filter") {
    exposureRows.replaceChildren();
    table.hidden = true;
    empty.hidden = true;
    exposureCount.textContent = "";
  }
  status.textContent = mode === "open" ? "Loading fleet…" : "Updating fleet…";
  fleet.setAttribute("aria-busy", "true");
  const params = new URLSearchParams({ limit: "50" });
  if (ecosystem.value) params.set("ecosystem", ecosystem.value);
  try {
    const [summary, exposures] = await Promise.all([
      mode === "filter" ? null : read("/summary", token, request.signal),
      read(`/exposures?${params}`, token, request.signal),
    ]);
    if (currentRequest !== request) return;
    if (summary) {
      for (const [name, node] of summaries) node.textContent = summary[name];
    }
    displayExposures(exposures);
    activeToken = token;
    fleet.hidden = false;
  } catch (error) {
    if (currentRequest !== request) return;
    if (error.statusCode === 401 || error.statusCode === 403) {
      activeToken = null;
      clearFleet();
      authError.textContent = "Enter a valid operations token to view the fleet.";
      authError.hidden = false;
    } else {
      connectionError.textContent = "The fleet could not be loaded. Try again.";
      connectionError.hidden = false;
    }
  } finally {
    if (currentRequest === request) {
      status.textContent = "";
      fleet.removeAttribute("aria-busy");
      refresh.disabled = activeToken === null;
    }
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  loadFleet(tokenInput.value, "open");
});

refresh.addEventListener("click", () => {
  if (activeToken !== null) loadFleet(activeToken, "refresh");
});

ecosystem.addEventListener("change", () => {
  if (activeToken !== null) loadFleet(activeToken, "filter");
});
