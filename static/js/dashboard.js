const element = id => document.getElementById(id);
const append = (parent, tag, label) => {
  const node = document.createElement(tag);
  if (label !== undefined) node.textContent = label;
  parent.append(node);
  return node;
};

async function api(path, data) {
  const options = data === undefined ? undefined : {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(data)
  };
  const response = await fetch(path, options);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

async function run(button, action) {
  if (button) button.disabled = true;
  element("status").textContent = "";
  try { await action(); }
  catch (error) { element("status").textContent = error.message; }
  finally { if (button) button.disabled = false; }
}

function metrics(container, entries) {
  container.replaceChildren();
  for (const [label, value] of entries) {
    const card = append(container, "div", label);
    card.className = "metric";
    append(card, "strong", value);
  }
}

async function overview() {
  const data = await api("/api/overview");
  if (element("stats")) {
    metrics(element("stats"), [["Registered", data.registered], ["Authorized", data.authorized],
      ["Revoked", data.revoked], ["Attempts", data.attempts], ["Accepted", data.successes],
      ["Rejected", data.failures]]);
    element("history").replaceChildren();
    for (const entry of data.history) {
      append(element("history"), "li", [entry.receiver, entry.protocol,
        entry.accepted ? "accepted" : "rejected", entry.vehicle_id].filter(Boolean).join(" · "));
    }
    if (!data.history.length) append(element("history"), "li", "No authentication attempts yet.");
  }
  if (element("vehicles")) {
    element("version").textContent = "Authorization version " + data.version +
      " · Roster " + data.authorization_bytes["schnorr-or"] + " bytes";
    element("vehicles").replaceChildren();
    for (const vehicle of data.vehicles) {
      const row = append(element("vehicles"), "tr");
      append(row, "td", vehicle.id);
      append(row, "td", vehicle.state);
      const cell = append(row, "td");
      if (vehicle.state !== "revoked") {
        const pending = vehicle.state === "pending";
        const button = append(cell, "button", pending ? "Authorize" : "Revoke");
        button.onclick = () => run(button, async () => {
          await api("/api/vehicles/" + vehicle.id + "/" + (pending ? "authorized" : "revoked"), {});
          await overview();
        });
      }
    }
  }
  if (element("senders")) {
    for (const vehicle of data.vehicles.filter(entry => entry.state === "authorized")) {
      append(element("senders"), "option", vehicle.id);
    }
  }
}

for (const [formId, action] of [["register", async (data, form) => {
  await api("/api/vehicles", data);
  form.reset();
  await overview();
}], ["authenticate", async data => {
  const result = await api("/api/authenticate", data);
  element("output").textContent = JSON.stringify(result, null, 2);
  const cards = [["Decision", result.result.accepted ? "Accepted" : "Rejected"],
    ["Generation", (result.metrics.generation_ns / 1e6).toFixed(3) + " ms"],
    ["Verification", (result.metrics.verification_ns / 1e6).toFixed(3) + " ms"],
    ["Wire bytes", result.metrics.total_bytes]];
  if (result.group_size !== null) cards.push(["Authorized group", result.group_size]);
  metrics(element("auth-summary"), cards);
}]]) {
  const form = element(formId);
  if (form) form.onsubmit = event => {
    event.preventDefault();
    run(event.submitter, () => action(Object.fromEntries(new FormData(form)), form));
  };
}

if (element("refresh")) element("refresh").onclick = event => run(event.target, async () => {
  await api("/api/refresh", {});
  await overview();
});
for (const button of document.querySelectorAll("[data-case]")) {
  button.onclick = () => run(button, async () => {
    const result = await api("/api/validation/" + button.dataset.case, {});
    element("output").textContent = JSON.stringify(result, null, 2);
  });
}

async function performance() {
  const [summary, security] = await Promise.all([fetch("/artifact/results/benchmark_summary.csv"),
    fetch("/artifact/results/security_test_results.json")]);
  if (summary.ok) {
    const rows = (await summary.text()).trim().split(/\r?\n/).map(line => line.split(","));
    const [header, ...observations] = rows;
    const selected = ["group_size", "protocol", "metric", "mean", "p95", "successful", "failed"];
    const indices = selected.map(name => header.indexOf(name));
    const headings = append(append(element("comparison"), "thead"), "tr");
    selected.forEach(name => append(headings, "th", name.replace("_", " ")));
    const body = append(element("comparison"), "tbody");
    for (const observation of observations) {
      const row = append(body, "tr");
      indices.forEach(index => append(row, "td", observation[index]));
    }
  }
  if (security.ok) {
    for (const test of (await security.json()).tests) {
      append(element("validation-results"), "li", test.id + " · " + test.description + " · " + test.status);
    }
  }
  if (!summary.ok || !security.ok) element("status").textContent = "Some experimental evidence is unavailable.";
}
if (element("comparison")) run(null, performance);
if (element("stats") || element("vehicles") || element("senders")) run(null, overview);
