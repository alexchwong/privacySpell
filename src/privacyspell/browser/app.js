"use strict";

const $ = (id) => document.getElementById(id);
const token = location.hash.slice(1);
const tabs = ["detect", "redact", "restore"];
const state = {config: null, sourceFileText: null, rules: null, detected: null,
  redaction: null, restored: null, saved: false, busy: false};

function status(message, error = false) {
  $("status").textContent = message;
  $("status").classList.toggle("error", error);
}

function selectTab(name, focus = false) {
  for (const tab of tabs) {
    const active = tab === name;
    const button = $(`tab-${tab}`);
    button.setAttribute("aria-selected", active);
    button.tabIndex = active ? 0 : -1;
    $(tab).hidden = !active;
  }
  if (focus) $(`tab-${name}`).focus();
}

tabs.forEach((name, index) => {
  const tab = $(`tab-${name}`);
  tab.addEventListener("click", () => selectTab(name));
  tab.addEventListener("keydown", (event) => {
    let next;
    if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
    else if (event.key === "ArrowLeft") next = (index + tabs.length - 1) % tabs.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = tabs.length - 1;
    else return;
    event.preventDefault();
    selectTab(tabs[next], true);
  });
});

function table(target, headers, rows, empty) {
  const container = $(target);
  container.replaceChildren();
  if (!rows.length) {
    const message = document.createElement("p");
    message.className = "meta";
    message.textContent = empty;
    container.append(message);
    return;
  }
  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  wrap.tabIndex = 0;
  const element = document.createElement("table");
  const heading = element.createTHead().insertRow();
  for (const label of headers) {
    const th = document.createElement("th");
    th.scope = "col";
    th.textContent = label;
    heading.append(th);
  }
  const body = element.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    for (const value of row) tr.insertCell().textContent = value;
  }
  wrap.append(element);
  container.append(wrap);
}

function renderTables() {
  const rows = (state.detected?.matches ?? []).map((hit) => [hit.text, hit.category,
    hit.score.toFixed(3), hit.source, `${hit.start}–${hit.end}`]);
  for (const tab of tabs) {
    table(`${tab}-matches`, ["Match", "Category", "Score", "Source", "Position"], rows,
      state.detected ? "No matches found. Review the text before sharing." : "Run Detect to see matches.");
  }
  table("map-entries", ["Placeholder", "Original value"], Object.entries(state.redaction?.mapping.entries ?? {}),
    "No placeholders were created.");
}

function render() {
  const detected = state.detected;
  const redaction = state.redaction;
  for (const name of tabs) $(`${name}-controls`).disabled = state.busy || !state.config;
  $("categories").hidden = !$("override").checked;
  $("next-redact").disabled = !detected;
  $("run-redact").disabled = !detected || !!redaction;
  $("next-restore").disabled = !redaction;
  $("redacted-result").hidden = !redaction;
  $("run-restore").disabled = !redaction;
  $("restore-input").disabled = !redaction;
  $("copy-restored").disabled = state.restored === null;
  $("private-map").hidden = !redaction;
  $("save-map").disabled = !redaction;
  $("redact-hint").textContent = detected
    ? "Redact uses the exact match positions below. It does not run detection again."
    : "Run Detect first to bring the original text and match table here.";
  $("restore-hint").textContent = redaction
    ? "The matching private map is loaded. You can edit the redacted text before restoring."
    : "Run Redact first to bring the redacted text and its private map here.";
  $("map-note").textContent = state.saved ? "A private copy of this map has been saved."
    : "Unsaved map: refreshing, closing this page, or changing detection inputs will discard it.";
  $("settings").textContent = detected ? [
    `${detected.categories.join(", ")} · Person audit ${detected.person_audit ? "on" : "off"}`,
    detected.warning, "Positions are Unicode character offsets; rule scores are heuristic."
  ].filter(Boolean).join(" ") : "";
}

function invalidate() {
  const lostMap = state.redaction && !state.saved;
  Object.assign(state, {detected: null, redaction: null, restored: null, saved: false});
  for (const id of ["redact-original", "redacted", "restore-input", "restored", "map-path"]) $(id).value = "";
  renderTables();
  render();
  status(lostMap ? "Unsaved map cleared. Run Detect again." : "");
}

async function api(action, data) {
  if (!token) throw new Error("Open the URL printed by privacyspell-gui to start a session.");
  const response = await fetch(`/api/${action}`, {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-PrivacySpell-Session": token},
    body: JSON.stringify(data)
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

async function work(message, operation) {
  if (state.busy) return;
  state.busy = true;
  status(message);
  render();
  try {
    await operation();
  } catch (error) {
    status(error.message || "Operation failed.", true);
  } finally {
    state.busy = false;
    render();
  }
}

function setSource(text, filename = "") {
  $("original").value = text;
  state.sourceFileText = filename ? text : null;
  $("source-name").textContent = filename ? `${filename} · Original line endings preserved until edited.` : "";
}

async function readUtf8(file) {
  if (file.size > 16 * 1024 * 1024) throw new Error("File is too large. Try a smaller file.");
  try {
    return new TextDecoder("utf-8", {fatal: true, ignoreBOM: true}).decode(await file.arrayBuffer());
  } catch {
    throw new Error("Could not open a valid UTF-8 file.");
  }
}

$("original").addEventListener("input", () => {
  state.sourceFileText = null;
  $("source-file").value = $("source-name").textContent = "";
  invalidate();
});
$("source-file").addEventListener("change", () => {
  const file = $("source-file").files[0];
  if (!file) return;
  invalidate();
  setSource("");
  work("Reading text file…", async () => {
    try {
      setSource(await readUtf8(file), file.name);
      status("Text file loaded. Run Detect to review matches.");
    } catch (error) {
      $("source-file").value = "";
      throw error;
    }
  });
});
$("clear").addEventListener("click", () => {
  $("source-file").value = "";
  setSource("");
  invalidate();
});
$("example").addEventListener("click", () => {
  $("source-file").value = $("rules").value = "";
  $("audit").checked = $("override").checked = false;
  for (const input of $("categories").querySelectorAll("input")) input.checked = true;
  state.rules = null;
  setSource(state.config.example);
  invalidate();
});
$("rules").addEventListener("change", () => {
  const file = $("rules").files[0];
  if (!file) return;
  invalidate();
  state.rules = null;
  work("Reading rules file…", async () => {
    try {
      state.rules = await readUtf8(file);
      status("Rules file loaded. Run Detect to apply it.");
    } catch (error) {
      $("rules").value = "";
      throw error;
    }
  });
});
$("clear-rules").addEventListener("click", () => {
  $("rules").value = "";
  state.rules = null;
  invalidate();
});
for (const id of ["override", "categories", "audit"]) $(id).addEventListener("change", invalidate);

$("run-detect").addEventListener("click", () => {
  if (state.redaction && !state.saved && !confirm("Run Detect again and discard the unsaved map?")) return;
  invalidate();
  work("Detecting matches locally…", async () => {
    const text = state.sourceFileText ?? $("original").value;
    const categories = $("override").checked
      ? Array.from($("categories").querySelectorAll("input:checked"), (input) => input.value) : null;
    const result = await api("detect", {text, categories, rules: state.rules, person_audit: $("audit").checked});
    state.detected = {...result, text};
    $("redact-original").value = text;
    renderTables();
    status(`${result.matches.length} ${result.matches.length === 1 ? "match" : "matches"}. Review before redacting.`);
  });
});
$("next-redact").addEventListener("click", () => selectTab("redact", true));
$("run-redact").addEventListener("click", () => work("Applying the detected matches…", async () => {
  const {text, matches} = state.detected;
  state.redaction = await api("redact", {text, matches});
  $("redacted").value = $("restore-input").value = state.redaction.text;
  renderTables();
  status("Redacted text and its private map are ready in Restore.");
}));
$("next-restore").addEventListener("click", () => selectTab("restore", true));

$("restore-input").addEventListener("input", () => {
  state.restored = null;
  $("restored").value = "";
  render();
  status("Redacted text edited. The private map is unchanged.");
});
$("run-restore").addEventListener("click", () => work("Restoring placeholders…", async () => {
  state.restored = null;
  $("restored").value = "";
  const {text: originalRedaction, mapping} = state.redaction;
  const edited = $("restore-input").value;
  // Textareas normalize line endings; keep the exact file text for an unchanged round trip.
  const text = edited === originalRedaction.replace(/\r\n?/g, "\n") ? originalRedaction : edited;
  const result = await api("restore", {text, mapping});
  state.restored = $("restored").value = result.text;
  status("Text restored locally. Keep it private.");
}));
$("save-map").addEventListener("click", () => work("Saving the private map…", async () => {
  const path = $("map-path").value.trim();
  if (!path) throw new Error("Enter an unused path for the private map.");
  await api("save-map", {path, mapping: state.redaction.mapping});
  state.saved = true;
  status("Private map saved. Keep it separate from the redacted text.");
}));

for (const [id, getText] of [["copy-redacted", () => state.redaction.text], ["copy-restored", () => state.restored]]) {
  $(id).addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(getText());
      status("Copied to clipboard.");
    } catch {
      status("Could not copy automatically. Select the output and copy it manually.", true);
    }
  });
}

window.addEventListener("beforeunload", (event) => {
  if (state.redaction && !state.saved) {
    event.preventDefault();
    event.returnValue = true;
  }
});

renderTables();
work("Connecting to the local session…", async () => {
  state.config = await api("config", {});
  for (const category of state.config.categories) {
    const label = document.createElement("label");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.value = category;
    checkbox.checked = true;
    label.append(checkbox, ` ${category}`);
    $("categories").append(label);
  }
  status("Paste or open text to get started.");
});