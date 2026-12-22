"use strict";
(() => {
  const byId = (id) => document.getElementById(id);
  const state = { engagementId: null };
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
  const api = async (path) => {
    const response = await fetch(path, {
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Accept": "application/json" }
    });
    if (response.status === 401) throw new Error("Sign-in required");
    if (!response.ok) throw new Error("Request failed (" + response.status + ")");
    return response.status === 204 ? null : response.json();
  };
  async function showDetails(path, label) {
    const node = byId("jobs");
    clear(node);
    byId("job-hint").textContent = label;
    const detail = await api(path);
    const pre = document.createElement("pre");
    pre.className = "item";
    pre.textContent = JSON.stringify(detail, null, 2);
    node.appendChild(pre);
  }
  async function loadJobs(engagementId) {
    state.engagementId = engagementId;
    const node = byId("jobs");
    clear(node);
    byId("job-hint").textContent = "Loading jobs…";
    const jobs = await api("/api/engagements/" + encodeURIComponent(engagementId) + "/jobs?limit=100");
    byId("job-count").textContent = String(jobs.length);
    byId("job-hint").textContent = "Recent jobs for " + engagementId;
    if (!jobs.length) return empty(node, "No jobs in this engagement.");
    jobs.forEach((job) => node.appendChild(item(
      job.capability_id + " · " + job.status,
      "Job " + job.job_id + " · " + job.created_at,
      () => showDetails("/api/jobs/" + encodeURIComponent(job.job_id), "Job details").catch((error) => setStatus(error.message, true))
    )));
  }
  async function refresh() {
    byId("refresh").disabled = true;
    setStatus("Refreshing");
    try {
      const me = await api("/api/me");
      byId("identity").textContent = me.subject + " · " + me.issuer;
      byId("logout").disabled = false;
      const [engagements, approvals] = await Promise.all([
        api("/api/engagements"),
        api("/api/approvals?limit=100")
      ]);
      const engagementNode = byId("engagements");
      clear(engagementNode);
      byId("engagement-count").textContent = String(engagements.length);
      if (!engagements.length) empty(engagementNode, "No accessible engagements.");
      engagements.forEach((engagement) => engagementNode.appendChild(item(
        engagement.name,
        engagement.status + " · " + engagement.engagement_id,
        () => loadJobs(engagement.engagement_id).catch((error) => setStatus(error.message, true))
      )));
      const approvalNode = byId("approvals");
      clear(approvalNode);
      byId("approval-count").textContent = String(approvals.length);
      if (!approvals.length) empty(approvalNode, "No pending approvals assigned to this account.");
      approvals.forEach((approval) => approvalNode.appendChild(item(
        approval.status + " · " + approval.reason,
        "Approval " + approval.approval_id + " · Engagement " + approval.engagement_id,
        () => showDetails("/api/approvals/" + encodeURIComponent(approval.approval_id), "Approval details").catch((error) => setStatus(error.message, true))
      )));
      setStatus("Authenticated");
    } catch (error) {
      byId("identity").textContent = "No authenticated session";
      byId("logout").disabled = true;
      setStatus(error.message, true);
      if (error.message === "Sign-in required") {
        byId("engagements").replaceChildren();
        byId("approvals").replaceChildren();
        empty(byId("engagements"), "Sign in to view engagements.");
        empty(byId("approvals"), "Sign in to view approvals.");
      }
    } finally {
      byId("refresh").disabled = false;
    }
  }
  byId("login").addEventListener("click", () => { window.location.assign("/auth/login"); });
  byId("logout").addEventListener("click", async () => {
    const csrf = cookieValue("__Host-nexusai_csrf");
    if (!csrf) { setStatus("CSRF cookie unavailable", true); return; }
    try {
      const response = await fetch("/auth/logout", {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "X-CSRF-Token": csrf }
      });
      if (!response.ok) throw new Error("Logout request failed (" + response.status + ")");
      byId("logout").disabled = true;
      await refresh();
      setStatus("Signed out");
    } catch (error) {
      setStatus(error.message, true);
    }
  });
  byId("refresh").addEventListener("click", refresh);
  refresh();
})();