"use strict";
(() => {
  const byId = (id) => document.getElementById(id);
  const state = { engagementId: null, selectedJobId: null, pollHandle: null, busy: false };
  const setStatus = (message, error = false) => {
    const node = byId("status");
    node.textContent = message;
    node.classList.toggle("error", error);
  };
  const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); };
  const empty = (node, message) => {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = message;
    node.appendChild(p);
  };
  const item = (title, detail, onClick) => {
    const button = document.createElement("button");
    button.className = "item";
    button.type = "button";
    const strong = document.createElement("strong");
    strong.textContent = title;
    const small = document.createElement("small");
    small.textContent = detail;
    button.append(strong, small);
    if (onClick) button.addEventListener("click", onClick);
    else button.disabled = true;
    return button;
  };
  const cookieValue = (name) => {
    const prefix = name + "=";
    const match = document.cookie.split(";").map((part) => part.trim()).find((part) => part.startsWith(prefix));
    return match ? decodeURIComponent(match.slice(prefix.length)) : "";
  };
  const api = async (path, options = {}) => {
    const headers = { "Accept": "application/json", ...(options.headers || {}) };
    if (options.method && options.method !== "GET") {
      const csrf = cookieValue("__Host-nexusai_csrf");
      if (!csrf) throw new Error("CSRF cookie unavailable");
      headers["X-CSRF-Token"] = csrf;
      headers["Content-Type"] = "application/json";
    }
    const response = await fetch(path, {
      ...options, credentials: "same-origin", cache: "no-store", headers
    });
    if (response.status === 401) throw new Error("Sign-in required");
    if (!response.ok) throw new Error("Request failed (" + response.status + ")");
    return response.status === 204 ? null : response.json();
  };
  const post = (path, value) => api(path, { method: "POST", body: JSON.stringify(value) });
  async function showJob(job) {
    state.selectedJobId = job.job_id;
    const node = byId("jobs");
    clear(node);
    byId("job-hint").textContent = "Job " + job.job_id + " · " + job.status;
    const detail = await api("/api/jobs/" + encodeURIComponent(job.job_id));
    const pre = document.createElement("pre");
    pre.className = "item";
    pre.textContent = JSON.stringify(detail, null, 2);
    node.appendChild(pre);
    const outputButton = document.createElement("button");
    outputButton.type = "button";
    outputButton.className = "item";
    outputButton.textContent = "Load redacted worker output";
    outputButton.addEventListener("click", async () => {
      outputButton.disabled = true;
      try {
        const response = await fetch(
          "/api/jobs/" + encodeURIComponent(job.job_id) + "/output",
          { credentials: "same-origin", cache: "no-store", headers: { "Accept": "text/plain" } }
        );
        if (response.status === 401) throw new Error("Sign-in required");
        if (!response.ok) throw new Error("Worker output unavailable or not authorized");
        const output = await response.text();
        const outputNode = document.createElement("pre");
        outputNode.className = "item";
        outputNode.textContent = output;
        node.appendChild(outputNode);
      } catch (error) {
        setStatus(error.message, true);
      } finally {
        outputButton.disabled = false;
      }
    });
    node.appendChild(outputButton);
    const events = await api("/api/jobs/" + encodeURIComponent(job.job_id) + "/events?limit=100");
    const heading = document.createElement("h3");
    heading.textContent = "Recent audit events (maximum 100)";
    node.appendChild(heading);
    if (!events.length) empty(node, "No job events recorded.");
    events.forEach((event) => {
      const line = document.createElement("pre");
      line.className = "item";
      line.textContent = JSON.stringify(event, null, 2);
      node.appendChild(line);
    });
  }
  async function loadJobs(engagementId) {
    state.engagementId = engagementId;
    state.selectedJobId = null;
    await loadMembers();
    const node = byId("jobs");
    clear(node);
    byId("job-hint").textContent = "Loading jobs…";
    const jobs = await api("/api/engagements/" + encodeURIComponent(engagementId) + "/jobs?limit=100");
    byId("job-count").textContent = String(jobs.length);
    byId("job-hint").textContent = "Recent jobs for " + engagementId + " · refreshes every 15 seconds";
    if (!jobs.length) return empty(node, "No jobs in this engagement.");
    jobs.forEach((job) => node.appendChild(item(
      job.capability_id + " · " + job.status,
      "Job " + job.job_id + " · " + job.created_at,
      () => showJob(job).catch((error) => setStatus(error.message, true))
    )));
  }
  async function loadMembers() {
    if (!state.engagementId) throw new Error("Select an engagement first");
    const roster = await api("/api/engagements/" + encodeURIComponent(state.engagementId) + "/members?limit=100");
    const node = byId("member-roster");
    clear(node);
    if (!roster.length) return empty(node, "No members returned.");
    roster.forEach((member) => node.appendChild(item(
      member.subject + " · " + member.role,
      "Added by " + member.added_by + " · " + member.added_at
    )));
  }
  async function loadScope() {
    if (!state.engagementId) throw new Error("Select an engagement first");
    const rules = await api("/api/engagements/" + encodeURIComponent(state.engagementId) + "/scope");
    const editable = rules.map((rule) => ({
      rule_id: rule.rule_id, effect: rule.effect,
      target_pattern: rule.target_pattern, operations: rule.operations
    }));
    byId("scope-json").value = JSON.stringify(editable, null, 2);
  }
  async function refresh() {
    if (state.busy) return;
    state.busy = true;
    byId("refresh").disabled = true;
    setStatus("Refreshing");
    try {
      const me = await api("/api/me");
      byId("identity").textContent = me.subject + " · " + me.issuer;
      byId("logout").disabled = false;
      const [engagements, approvals] = await Promise.all([
        api("/api/engagements"), api("/api/approvals?limit=100")
      ]);
      const engagementNode = byId("engagements");
      clear(engagementNode);
      byId("engagement-count").textContent = String(engagements.length);
      if (!engagements.length) empty(engagementNode, "No accessible engagements.");
      engagements.forEach((engagement) => engagementNode.appendChild(item(
        engagement.name,
        engagement.status + " · " + engagement.engagement_id,
        () => loadJobs(engagement.engagement_id)
          .then(() => { byId("selected-engagement").textContent = engagement.name; })
          .catch((error) => setStatus(error.message, true))
      )));
      const approvalNode = byId("approvals");
      clear(approvalNode);
      byId("approval-count").textContent = String(approvals.length);
      if (!approvals.length) empty(approvalNode, "No pending approvals assigned to this account.");
      approvals.forEach((approval) => approvalNode.appendChild(item(
        approval.status + " · " + approval.reason,
        "Approval " + approval.approval_id + " · Engagement " + approval.engagement_id,
        async () => {
          const detail = await api("/api/approvals/" + encodeURIComponent(approval.approval_id));
          const node = byId("jobs");
          clear(node);
          byId("job-hint").textContent = "Approval details";
          const pre = document.createElement("pre");
          pre.className = "item";
          pre.textContent = JSON.stringify(detail, null, 2);
          node.appendChild(pre);
        }
      )));
      if (state.engagementId) await loadJobs(state.engagementId);
      setStatus("Authenticated · refreshed");
    } catch (error) {
      byId("identity").textContent = "No authenticated session";
      byId("logout").disabled = true;
      setStatus(error.message, true);
      if (error.message === "Sign-in required") {
        byId("engagements").replaceChildren();
        byId("approvals").replaceChildren();
        empty(byId("engagements"), "Sign in to view engagements.");
        empty(byId("approvals"), "Sign in to view approvals.");
        if (state.pollHandle) window.clearInterval(state.pollHandle);
      }
    } finally {
      state.busy = false;
      byId("refresh").disabled = false;
    }
  }
  async function manageMember(action) {
    if (!state.engagementId) throw new Error("Select an engagement first");
    const subject = byId("member-subject").value.trim();
    const role = byId("member-role").value;
    if (!subject) throw new Error("Enter the exact identity-provider subject");
    if (action === "add") await post("/api/engagements/" + encodeURIComponent(state.engagementId) + "/members", { subject, role });
    if (action === "role") await post("/api/engagements/" + encodeURIComponent(state.engagementId) + "/members/role", { subject, role });
    if (action === "remove") await post("/api/engagements/" + encodeURIComponent(state.engagementId) + "/members/remove", { subject });
    await loadMembers();
    setStatus("Membership request completed");
  }
  byId("login").addEventListener("click", () => { window.location.assign("/auth/login"); });
  byId("logout").addEventListener("click", async () => {
    try {
      await post("/auth/logout", {});
      byId("logout").disabled = true;
      state.engagementId = null;
      await refresh();
      setStatus("Signed out");
    } catch (error) { setStatus(error.message, true); }
  });
  byId("refresh").addEventListener("click", refresh);
  byId("load-scope").addEventListener("click", () => loadScope().catch((error) => setStatus(error.message, true)));
  byId("save-scope").addEventListener("click", async () => {
    try {
      if (!state.engagementId) throw new Error("Select an engagement first");
      const rules = JSON.parse(byId("scope-json").value);
      if (!Array.isArray(rules) || rules.length < 1 || rules.length > 10000) throw new Error("Scope must be an array of 1–10,000 rules");
      await post("/api/engagements/" + encodeURIComponent(state.engagementId) + "/scope", { rules });
      setStatus("Scope replacement accepted; active jobs will fail their next authorization guard");
    } catch (error) { setStatus(error.message, true); }
  });
  byId("set-status").addEventListener("click", async () => {
    try {
      if (!state.engagementId) throw new Error("Select an engagement first");
      await post("/api/engagements/" + encodeURIComponent(state.engagementId) + "/status", { status: byId("engagement-status").value });
      setStatus("Engagement status updated");
      await refresh();
    } catch (error) { setStatus(error.message, true); }
  });
  document.querySelectorAll("[data-member-action]").forEach((button) => {
    button.addEventListener("click", () => manageMember(button.dataset.memberAction)
      .catch((error) => setStatus(error.message, true)));
  });
  refresh();
  state.pollHandle = window.setInterval(() => {
    if (!document.hidden && state.engagementId) refresh();
  }, 15000);
})();