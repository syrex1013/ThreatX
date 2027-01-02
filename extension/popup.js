const $ = (id) => document.getElementById(id);

async function refreshState() {
  const st = await chrome.runtime.sendMessage({ type: "getState" });
  const lines = [];
  lines.push(st.capturing
    ? `● Recording tab ${st.tabId}`
    : "○ Not recording");
  lines.push(`ingested: ${st.ingested} · queued: ${st.queued} · failed: ${st.failed}`);
  if (st.lastError) lines.push(st.lastError);
  $("status").textContent = lines.join("\n");
  $("error").textContent = st.capturing ? "" : (st.lastError || "");
}

$("save").addEventListener("click", async () => {
  await chrome.storage.local.set({
    serverUrl: $("serverUrl").value.trim(),
    token: $("token").value.trim(),
    taskId: $("taskId").value.trim(),
  });
  $("save").textContent = "Saved ✓";
  setTimeout(() => ($("save").textContent = "Save settings"), 1200);
});

$("start").addEventListener("click", async () => {
  const out = await chrome.runtime.sendMessage({ type: "start" });
  if (out && out.ok === false) $("error").textContent = out.error || "failed to start";
  refreshState();
});

$("stop").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "stop" });
  refreshState();
});

$("flush").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "flushNow" });
  refreshState();
});

$("syncRole").addEventListener("click", async () => {
  const out = await chrome.runtime.sendMessage({
    type: "syncRole",
    taskId: $("taskId").value.trim(),
    role: $("role").value.trim(),
    csrfCookie: $("csrfCookie").value.trim(),
    csrfHeader: $("csrfHeader").value.trim(),
  });
  if (!out || out.ok === false) $("error").textContent = (out && out.error) || "sync failed";
  else { $("error").textContent = ""; $("syncRole").textContent = `Synced ${out.role} (${out.cookies} cookies) ✓`; setTimeout(() => ($("syncRole").textContent = "Sync role into RAM vault"), 1500); }
});

(async () => {
  const { serverUrl = "", token = "", taskId = "" } = await chrome.storage.local.get(["serverUrl", "token", "taskId"]);
  $("serverUrl").value = serverUrl;
  $("token").value = token;
  $("taskId").value = taskId;
  refreshState();
  setInterval(refreshState, 1500);
})();
