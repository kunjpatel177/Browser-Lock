import {
  AUTH_STATES,
  EXTENSION_PAGES,
  LOCK_REASONS,
  MESSAGE_TYPES,
} from "../utils/constants.js";
import {
  formatInactivityMinutes,
  formatTimestamp,
  getExtensionUrl,
  safeJsonParse,
} from "../utils/helpers.js";
import { sendMessage } from "../utils/messaging.js";
import {
  applyAppearance,
  bindPasswordToggle,
  downloadTextFile,
  renderPasswordStrength,
  showConfirmDialog,
  showToast,
  watchAppearanceChanges,
} from "../utils/ui-helpers.js";
import {
  evaluatePasswordStrength,
  normalizeDomain,
  validatePinFormat,
} from "../utils/validators.js";

const PRESET_VALUES = new Set([0.5, 1, 2, 5, 10, 15, 30, 60, 0]);
const DAY_LABELS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const ACCENT_PALETTE = [
  { id: "blue", label: "Security Blue", hex: "#0f62fe" },
  { id: "cobalt", label: "Deep Cobalt", hex: "#1d4ed8" },
  { id: "sapphire", label: "Nordic Sapphire", hex: "#0369a1" },
  { id: "indigo", label: "Executive Indigo", hex: "#4f46e5" },
  { id: "teal", label: "Cyber Teal", hex: "#0d9488" },
  { id: "emerald", label: "Emerald Green", hex: "#059669" },
  { id: "mint", label: "Jade Mint", hex: "#047857" },
  { id: "forest", label: "Sentinel Pine", hex: "#15803d" },
  { id: "cyan", label: "Arctic Cyan", hex: "#0284c7" },
  { id: "violet", label: "Royal Violet", hex: "#7c3aed" },
  { id: "purple", label: "Obsidian Purple", hex: "#6d28d9" },
  { id: "fuchsia", label: "Neon Orchid", hex: "#a21caf" },
  { id: "rose", label: "Velour Rose", hex: "#e11d48" },
  { id: "crimson", label: "Guard Crimson", hex: "#be123c" },
  { id: "coral", label: "Signal Terracotta", hex: "#c2410c" },
  { id: "amber", label: "Sovereign Gold", hex: "#b45309" },
  { id: "bronze", label: "Titanium Bronze", hex: "#78350f" },
  { id: "slate", label: "Graphite Slate", hex: "#475569" },
  { id: "charcoal", label: "Carbon Steel", hex: "#334155" },
];
const SECTION_ORDER = [
  "overview",
  "general",
  "security",
  "schedules",
  "websites",
  "appearance",
  "activity-logs",
  "backup",
  "about",
];

let statusData = null;
let logsPage = 1;
const logsPageSize = 15;
let lastRegenKey = "";
let prefetchedEnrollChallenge = null;
let prefetchedEnrollAt = 0;

async function ensureEnrollChallenge(force = false) {
  if (
    !force &&
    prefetchedEnrollChallenge &&
    Date.now() - prefetchedEnrollAt < 90000
  ) {
    return prefetchedEnrollChallenge;
  }
  const chRes = await sendMessage(MESSAGE_TYPES.GET_WEBAUTHN_CHALLENGE);
  if (chRes.ok && chRes.data?.challenge) {
    prefetchedEnrollChallenge = chRes.data.challenge;
    prefetchedEnrollAt = Date.now();
    return prefetchedEnrollChallenge;
  }
  return null;
}

const navButtons = Array.from(document.querySelectorAll(".nav-item"));
const sections = new Map(
  Array.from(document.querySelectorAll(".settings-section")).map((el) => [
    el.id.replace("section-", ""),
    el,
  ]),
);

const els = {
  reauthOverlay: document.getElementById("reauth-overlay"),
  reauthForm: document.getElementById("reauth-form"),
  reauthPassword: document.getElementById("reauth-password"),
  reauthToggle: document.getElementById("toggle-reauth-pw"),
  reauthError: document.getElementById("reauth-error"),

  ovLockBadge: document.getElementById("ov-lock-badge"),
  ovTamperAlert: document.getElementById("ov-tamper-alert"),
  ovTamperText: document.getElementById("ov-tamper-text"),
  ovDismissTamper: document.getElementById("ov-dismiss-tamper"),
  ovSecurityStatus: document.getElementById("ov-security-status"),
  ovAutolockStatus: document.getElementById("ov-autolock-status"),
  ovWebsitesCount: document.getElementById("ov-websites-count"),
  ovIncognitoStatus: document.getElementById("ov-incognito-status"),
  ovDiagnostics: document.getElementById("ov-diagnostics"),
  ovConfigSummary: document.getElementById("ov-config-summary"),
  ovRecentLogs: document.getElementById("ov-recent-logs"),

  genStartup: document.getElementById("gen-startup"),
  genDedicatedWin: document.getElementById("gen-dedicated-win"),
  genAutolock: document.getElementById("gen-autolock"),
  genTimeoutPreset: document.getElementById("gen-timeout-preset"),
  genTimeoutCustom: document.getElementById("gen-timeout-custom"),
  genGraceSec: document.getElementById("gen-grace-sec"),
  genOslock: document.getElementById("gen-oslock"),
  genFocusloss: document.getElementById("gen-focusloss"),
  genRestore: document.getElementById("gen-restore"),
  genLockHistory: document.getElementById("gen-lock-history"),
  genLockBookmarks: document.getElementById("gen-lock-bookmarks"),
  genLockDownloads: document.getElementById("gen-lock-downloads"),
  genLockSettings: document.getElementById("gen-lock-settings"),
  genShortcutStatus: document.getElementById("gen-shortcut-status"),

  secCurrentPw: document.getElementById("sec-current-pw"),
  secNewPw: document.getElementById("sec-new-pw"),
  secConfirmPw: document.getElementById("sec-confirm-pw"),
  pinStatusBadge: document.getElementById("pin-status-badge"),
  pinMasterPw: document.getElementById("pin-master-pw"),
  pinValueInput: document.getElementById("pin-value-input"),
  btnRemovePin: document.getElementById("btn-remove-pin"),
  webauthnBadge: document.getElementById("webauthn-status-badge"),
  webauthnDesc: document.getElementById("webauthn-desc"),
  webauthnMasterPw: document.getElementById("webauthn-master-pw"),
  btnEnrollWebauthn: document.getElementById("btn-enroll-webauthn"),
  btnRemoveWebauthn: document.getElementById("btn-remove-webauthn"),
  regenPwInput: document.getElementById("regen-pw-input"),
  regenKeyResult: document.getElementById("regen-key-result"),
  regenKeyCode: document.getElementById("regen-key-code"),
  secMaxAttempts: document.getElementById("sec-max-attempts"),
  secPinAttempts: document.getElementById("sec-pin-attempts"),
  secCooldownSec: document.getElementById("sec-cooldown-sec"),
  secProgressive: document.getElementById("sec-progressive"),
  secSensitiveAuth: document.getElementById("sec-sensitive-auth"),

  schBrowserEnabled: document.getElementById("sch-browser-enabled"),
  schBrowserDays: document.getElementById("sch-browser-days"),
  schBrowserStart: document.getElementById("sch-browser-start"),
  schBrowserEnd: document.getElementById("sch-browser-end"),
  schWebsiteEnabled: document.getElementById("sch-website-enabled"),
  schWebsiteDays: document.getElementById("sch-website-days"),
  schWebsiteStart: document.getElementById("sch-website-start"),
  schWebsiteEnd: document.getElementById("sch-website-end"),

  siteUnlockMinutes: document.getElementById("site-unlock-minutes"),
  siteDomainInput: document.getElementById("site-domain-input"),
  sitePathInput: document.getElementById("site-path-input"),
  siteExemptInput: document.getElementById("site-exempt-input"),
  siteNoteInput: document.getElementById("site-note-input"),
  siteDurationOverride: document.getElementById("site-duration-override"),
  siteSubdomainsInput: document.getElementById("site-subdomains-input"),
  siteRelockClose: document.getElementById("site-relock-close"),
  siteSearch: document.getElementById("site-search"),
  siteFilter: document.getElementById("site-filter"),
  websitesList: document.getElementById("websites-list"),

  appTheme: document.getElementById("app-theme"),
  appAccent: document.getElementById("app-accent"),
  appAccentPicker: document.getElementById("app-accent-picker"),
  appAccentHex: document.getElementById("app-accent-hex"),
  accentSwatches: document.getElementById("accent-swatches"),
  appAnimations: document.getElementById("app-animations"),
  appStealth: document.getElementById("app-stealth"),
  appGreeting: document.getElementById("app-greeting"),

  logsSearch: document.getElementById("logs-search"),
  logsEventFilter: document.getElementById("logs-event-filter"),
  logsStatusFilter: document.getElementById("logs-status-filter"),
  logsDateFrom: document.getElementById("logs-date-from"),
  logsDateTo: document.getElementById("logs-date-to"),
  logsTableContainer: document.getElementById("logs-table-container"),
  logsCountInfo: document.getElementById("logs-count-info"),
  logsPageInfo: document.getElementById("logs-page-info"),
  logsPrevBtn: document.getElementById("logs-prev-btn"),
  logsNextBtn: document.getElementById("logs-next-btn"),

  encExportPassphrase: document.getElementById("enc-export-passphrase"),
  importFileInput: document.getElementById("import-file-input"),
};

const secStrengthEls = {
  bars: [
    document.getElementById("sec-bar-1"),
    document.getElementById("sec-bar-2"),
    document.getElementById("sec-bar-3"),
    document.getElementById("sec-bar-4"),
  ],
  labelEl: document.getElementById("sec-strength-label"),
};

function bufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function bufferToBase64Url(buf) {
  return bufferToBase64(buf)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlToBuffer(str) {
  const padded =
    str.replace(/-/g, "+").replace(/_/g, "/") +
    "===".slice((str.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes.buffer;
}

function promptPassphraseModal(titleText, bodyText) {
  return new Promise((resolve) => {
    const backdrop = document.createElement("div");
    backdrop.className = "modal-backdrop";
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");

    const dialog = document.createElement("div");
    dialog.className = "modal-dialog";

    const title = document.createElement("h3");
    title.className = "modal-title";
    title.textContent = titleText;

    const body = document.createElement("p");
    body.className = "modal-body";
    body.textContent = bodyText;

    const form = document.createElement("form");
    const input = document.createElement("input");
    input.type = "password";
    input.className = "input";
    input.placeholder = "Enter backup passphrase";
    input.style.marginBottom = "16px";

    const actions = document.createElement("div");
    actions.className = "modal-actions";
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn btn-secondary";
    cancelBtn.textContent = "Cancel";
    const okBtn = document.createElement("button");
    okBtn.type = "submit";
    okBtn.className = "btn btn-primary";
    okBtn.textContent = "Decrypt & Import";
    actions.append(cancelBtn, okBtn);

    form.append(input, actions);
    dialog.append(title, body, form);
    backdrop.appendChild(dialog);
    document.body.appendChild(backdrop);
    input.focus();

    cancelBtn.addEventListener("click", () => {
      backdrop.remove();
      resolve(null);
    });
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const val = input.value;
      backdrop.remove();
      resolve(val);
    });
  });
}

function switchSection(sectionName) {
  const target = sections.has(sectionName) ? sectionName : "overview";
  navButtons.forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.section === target);
  });
  sections.forEach((el, key) => {
    el.classList.toggle("hidden", key !== target);
  });
  if (target === "activity-logs" && statusData?.auth?.sensitiveAuthenticated) {
    loadLogs();
  }
}

function createStatusBadge(status) {
  const span = document.createElement("span");
  const map = {
    success: "badge-success",
    warning: "badge-warning",
    error: "badge-danger",
    info: "badge-info",
  };
  span.className = `badge ${map[status] || "badge-info"}`;
  span.textContent = status;
  return span;
}

function renderLogsTable(container, items) {
  container.textContent = "";
  if (!items || items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state text-sm";
    empty.textContent = "No security activity events match the current filter.";
    container.appendChild(empty);
    return;
  }

  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  const table = document.createElement("table");
  table.className = "table";

  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  ["Timestamp", "Event", "Status", "Description", "Event ID"].forEach(
    (label) => {
      const th = document.createElement("th");
      th.textContent = label;
      headRow.appendChild(th);
    },
  );
  thead.appendChild(headRow);

  const tbody = document.createElement("tbody");
  for (const item of items) {
    const tr = document.createElement("tr");

    const tdTime = document.createElement("td");
    tdTime.textContent = formatTimestamp(item.timestamp);

    const tdType = document.createElement("td");
    tdType.className = "mono text-xs";
    tdType.textContent = item.eventType;

    const tdStatus = document.createElement("td");
    tdStatus.appendChild(createStatusBadge(item.status));

    const tdDesc = document.createElement("td");
    tdDesc.textContent = item.description;

    const tdId = document.createElement("td");
    tdId.className = "mono text-xs muted";
    tdId.textContent = item.id.slice(0, 8);

    tr.append(tdTime, tdType, tdStatus, tdDesc, tdId);
    tbody.appendChild(tr);
  }

  table.append(thead, tbody);
  wrap.appendChild(table);
  container.appendChild(wrap);
}

function renderSummaryBoxes(container, rows) {
  container.textContent = "";
  for (const [label, val] of rows) {
    const box = document.createElement("div");
    box.className = "summary-item";
    const k = document.createElement("div");
    k.className = "text-xs muted";
    k.textContent = label;
    const v = document.createElement("div");
    v.className = "text-sm";
    v.style.fontWeight = "600";
    v.textContent = val;
    box.append(k, v);
    container.appendChild(box);
  }
}

async function renderDiagnostics(runBenchmark = false) {
  const res = await sendMessage(MESSAGE_TYPES.GET_DIAGNOSTICS, {
    runBenchmark,
  });
  if (!res.ok || !res.data) return;
  const d = res.data;
  const usageText =
    typeof d.bytesInUse === "number"
      ? `${(d.bytesInUse / 1024).toFixed(1)} KB / ${(d.quotaBytes / (1024 * 1024)).toFixed(0)} MB`
      : "Unavailable";

  renderSummaryBoxes(els.ovDiagnostics, [
    ["Storage Usage", usageText],
    ["Active DNR Rules", `${d.dnrRuleCount} rule(s)`],
    [
      "Incognito Protection",
      d.incognitoAllowed ? "Enabled" : "Disabled in browser settings",
    ],
    [
      "PBKDF2 600k Benchmark",
      d.deriveMs !== null ? `${d.deriveMs} ms` : 'Click "Run Crypto Benchmark"',
    ],
  ]);
}

function renderOverview(data) {
  const {
    auth,
    security,
    schedules,
    protectedWebsitesCount,
    enabledWebsitesCount,
    recentLogs,
    shortcutInfo,
    incognitoAllowed,
  } = data;
  els.ovLockBadge.className = "badge badge-success";
  els.ovLockBadge.textContent = "Unlocked";

  if (auth.unacknowledgedFailures > 0) {
    els.ovTamperText.textContent = `${auth.unacknowledgedFailures} failed authentication attempt(s) occurred (last: ${formatTimestamp(auth.lastFailureAt)}).`;
    els.ovTamperAlert.classList.remove("hidden");
  } else {
    els.ovTamperAlert.classList.add("hidden");
  }

  const strongPosture = security.lockOnStartup && security.autoLockEnabled;
  els.ovSecurityStatus.textContent = strongPosture ? "Strong" : "Moderate";
  els.ovAutolockStatus.textContent =
    security.autoLockEnabled && security.inactivityTimeoutMinutes > 0
      ? formatInactivityMinutes(security.inactivityTimeoutMinutes)
      : "Disabled";
  els.ovWebsitesCount.textContent = `${enabledWebsitesCount} active (${protectedWebsitesCount} total)`;
  els.ovIncognitoStatus.textContent = incognitoAllowed
    ? "Enabled"
    : "Not Enabled";

  renderSummaryBoxes(els.ovConfigSummary, [
    ["Lock on Startup", security.lockOnStartup ? "Enabled" : "Disabled"],
    [
      "Dedicated Lock Window",
      security.dedicatedLockWindow !== false ? "Enabled" : "In-Tab",
    ],
    [
      "Quick PIN / Passkey",
      `${auth.pinConfigured ? "PIN On" : "PIN Off"} / ${auth.webauthnConfigured ? "Passkey On" : "Passkey Off"}`,
    ],
    ["Lock Shortcut", shortcutInfo?.shortcut || "Unassigned"],
    [
      "Scheduled Lock",
      schedules?.browserScheduleEnabled
        ? `${schedules.browserStartTime}–${schedules.browserEndTime}`
        : "Off",
    ],
    [
      "Base Cooldown",
      `${security.baseCooldownSeconds}s${security.progressiveCooldown ? " (progressive)" : ""}`,
    ],
  ]);

  renderDiagnostics(false);
  renderLogsTable(els.ovRecentLogs, recentLogs);
}

function renderGeneral(data) {
  const { security, shortcutInfo } = data;
  els.genStartup.checked = Boolean(security.lockOnStartup);
  els.genDedicatedWin.checked = security.dedicatedLockWindow !== false;
  els.genAutolock.checked = Boolean(security.autoLockEnabled);
  els.genGraceSec.value = String(security.autoLockGraceSeconds || 0);
  els.genOslock.checked = Boolean(security.lockOnOsLock);
  els.genFocusloss.checked = Boolean(security.lockOnFocusLoss);
  els.genRestore.checked = Boolean(security.restoreTabsOnUnlock);
  els.genLockHistory.checked = security.lockInternalHistory !== false;
  els.genLockBookmarks.checked = security.lockInternalBookmarks !== false;
  els.genLockDownloads.checked = security.lockInternalDownloads !== false;
  els.genLockSettings.checked = security.lockInternalSettings !== false;

  const timeout = Number(security.inactivityTimeoutMinutes);
  if (PRESET_VALUES.has(timeout)) {
    els.genTimeoutPreset.value = String(timeout);
    els.genTimeoutCustom.classList.add("hidden");
  } else {
    els.genTimeoutPreset.value = "custom";
    els.genTimeoutCustom.value = String(timeout);
    els.genTimeoutCustom.classList.remove("hidden");
  }

  const lockSc = shortcutInfo?.shortcut || "Unassigned";
  const panicSc = shortcutInfo?.panicShortcut || "Unassigned";
  els.genShortcutStatus.textContent = `Lock: ${lockSc} | Panic Lock: ${panicSc}`;
}

async function renderSecurity(data) {
  const { auth, security } = data;
  els.secMaxAttempts.value = String(security.maxFailedAttempts);
  els.secPinAttempts.value = String(security.pinMaxAttempts || 3);
  els.secCooldownSec.value = String(security.baseCooldownSeconds);
  els.secProgressive.checked = Boolean(security.progressiveCooldown);
  els.secSensitiveAuth.checked = Boolean(security.sensitiveActionAuth);

  els.pinStatusBadge.className = `badge ${auth.pinConfigured ? "badge-success" : "badge-info"}`;
  els.pinStatusBadge.textContent = auth.pinConfigured
    ? "Configured"
    : "Not Configured";
  els.btnRemovePin.classList.toggle("hidden", !auth.pinConfigured);

  els.webauthnBadge.className = `badge ${auth.webauthnConfigured ? "badge-success" : "badge-info"}`;
  els.webauthnBadge.textContent = auth.webauthnConfigured
    ? "Enrolled"
    : "Not Enrolled";
  els.btnRemoveWebauthn.classList.toggle("hidden", !auth.webauthnConfigured);

  let platformSupported = false;
  try {
    if (
      typeof window.PublicKeyCredential
        ?.isUserVerifyingPlatformAuthenticatorAvailable === "function"
    ) {
      platformSupported =
        await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    }
  } catch {
    platformSupported = false;
  }

  els.btnEnrollWebauthn.disabled = false;
  els.webauthnDesc.textContent = platformSupported
    ? "Windows Hello / Platform biometric authenticator detected. Enroll for local ES256/RS256 unlock verification."
    : "Platform authenticator not reported by browser (e.g., Windows Hello PIN/biometrics not configured or restricted). You may still test enrollment.";
  ensureEnrollChallenge(false).catch(() => {});
}

function renderDayPills(container, selectedDays) {
  container.textContent = "";
  const selectedSet = new Set(selectedDays || []);
  DAY_LABELS.forEach((label, dayIndex) => {
    const pill = document.createElement("label");
    pill.className = "day-pill";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.value = String(dayIndex);
    cb.checked = selectedSet.has(dayIndex);
    const txt = document.createElement("span");
    txt.textContent = label;
    pill.append(cb, txt);
    container.appendChild(pill);
  });
}

function getSelectedDays(container) {
  return Array.from(
    container.querySelectorAll('input[type="checkbox"]:checked'),
  ).map((cb) => Number(cb.value));
}

function renderSchedules(data) {
  const s = data.schedules || {};
  els.schBrowserEnabled.checked = Boolean(s.browserScheduleEnabled);
  renderDayPills(els.schBrowserDays, s.browserDays);
  els.schBrowserStart.value = s.browserStartTime || "18:00";
  els.schBrowserEnd.value = s.browserEndTime || "08:00";

  els.schWebsiteEnabled.checked = Boolean(s.websiteScheduleEnabled);
  renderDayPills(els.schWebsiteDays, s.websiteDays);
  els.schWebsiteStart.value = s.websiteStartTime || "09:00";
  els.schWebsiteEnd.value = s.websiteEndTime || "17:00";
}

function renderWebsites(data) {
  const { security, protectedWebsites } = data;
  els.siteUnlockMinutes.value = String(security.websiteUnlockMinutes);

  const search = els.siteSearch.value.trim().toLowerCase();
  const filter = els.siteFilter.value;

  const filtered = (protectedWebsites || []).filter((site) => {
    if (filter === "enabled" && !site.enabled) return false;
    if (filter === "disabled" && site.enabled) return false;
    if (search) {
      const hay =
        `${site.domain} ${site.pathPrefix || ""} ${site.note || ""}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  els.websitesList.textContent = "";
  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state text-sm";
    empty.textContent = "No protected website rules found.";
    els.websitesList.appendChild(empty);
    return;
  }

  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  const table = document.createElement("table");
  table.className = "table";

  const thead = document.createElement("thead");
  const hrow = document.createElement("tr");
  ["Rule", "Scope / Policy", "Note", "Enabled", "Actions"].forEach((t) => {
    const th = document.createElement("th");
    th.textContent = t;
    hrow.appendChild(th);
  });
  thead.appendChild(hrow);

  const tbody = document.createElement("tbody");
  for (const site of filtered) {
    const tr = document.createElement("tr");

    const tdDomain = document.createElement("td");
    tdDomain.className = "mono text-xs";
    tdDomain.textContent = `${site.domain}${site.pathPrefix || ""}`;

    const tdScope = document.createElement("td");
    tdScope.className = "text-xs";
    const parts = [site.includeSubdomains ? "Subdomains" : "Exact"];
    if (Array.isArray(site.exemptPaths) && site.exemptPaths.length > 0) {
      parts.push(`Exempt: ${site.exemptPaths.join(", ")}`);
    }
    if (Number.isInteger(site.unlockMinutes)) {
      parts.push(`${site.unlockMinutes}m`);
    }
    if (site.relockOnTabClose) {
      parts.push("Re-lock on close");
    }
    tdScope.textContent = parts.join(" • ");

    const tdNote = document.createElement("td");
    tdNote.className = "muted text-xs";
    tdNote.textContent = site.note || "—";

    const tdEnabled = document.createElement("td");
    const sw = document.createElement("label");
    sw.className = "switch";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = Boolean(site.enabled);
    cb.addEventListener("change", async () => {
      const res = await sendPrivilegedMessage(
        MESSAGE_TYPES.UPDATE_PROTECTED_WEBSITE,
        {
          id: site.id,
          updates: { enabled: cb.checked },
        },
      );
      if (!res.ok) {
        cb.checked = !cb.checked;
        showToast(res.error?.message || "Failed to update rule.", "danger");
      } else {
        await refreshAll();
      }
    });
    const slider = document.createElement("span");
    slider.className = "switch-slider";
    sw.append(cb, slider);
    tdEnabled.appendChild(sw);

    const tdActions = document.createElement("td");
    const actionWrap = document.createElement("div");
    actionWrap.className = "flex gap-2";

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn btn-secondary btn-sm";
    editBtn.textContent = "Edit";
    editBtn.addEventListener("click", () => openEditSitePrompt(site));

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger btn-sm";
    delBtn.textContent = "Remove";
    delBtn.addEventListener("click", async () => {
      const ok = await showConfirmDialog({
        title: "Remove Protected Website",
        message: `Remove protection rule for ${site.domain}?`,
        confirmText: "Remove",
        danger: true,
      });
      if (!ok) return;
      const res = await sendPrivilegedMessage(
        MESSAGE_TYPES.DELETE_PROTECTED_WEBSITE,
        { id: site.id },
      );
      if (res.ok) {
        showToast("Protected website removed.", "success");
        await refreshAll();
      } else {
        showToast(res.error?.message || "Unable to remove rule.", "danger");
      }
    });

    actionWrap.append(editBtn, delBtn);
    tdActions.appendChild(actionWrap);

    tr.append(tdDomain, tdScope, tdNote, tdEnabled, tdActions);
    tbody.appendChild(tr);
  }

  table.append(thead, tbody);
  wrap.appendChild(table);
  els.websitesList.appendChild(wrap);
}

function openEditSitePrompt(site) {
  const backdrop = document.createElement("div");
  backdrop.className = "modal-backdrop";
  backdrop.setAttribute("role", "dialog");
  backdrop.setAttribute("aria-modal", "true");

  const dialog = document.createElement("div");
  dialog.className = "modal-dialog";

  const title = document.createElement("h3");
  title.className = "modal-title";
  title.textContent = "Edit Protected Website";

  const form = document.createElement("form");

  const makeField = (labelText, value, type = "text", placeholder = "") => {
    const g = document.createElement("div");
    g.className = "form-group";
    const l = document.createElement("label");
    l.className = "form-label";
    l.textContent = labelText;
    const inp = document.createElement("input");
    inp.type = type;
    inp.className = "input";
    inp.value = value;
    if (placeholder) inp.placeholder = placeholder;
    g.append(l, inp);
    return { g, inp };
  };

  const fDomain = makeField("Domain", site.domain);
  const fPath = makeField(
    "Path Prefix (optional)",
    site.pathPrefix || "",
    "text",
    "/settings",
  );
  const fExempt = makeField(
    "Exempt Paths (comma-separated)",
    Array.isArray(site.exemptPaths) ? site.exemptPaths.join(", ") : "",
    "text",
    "/public, /docs",
  );
  const fDuration = makeField(
    "Custom Unlock Duration (minutes, blank = default)",
    site.unlockMinutes ? String(site.unlockMinutes) : "",
    "number",
  );
  const fNote = makeField("Note", site.note || "");

  const checksWrap = document.createElement("div");
  checksWrap.className = "flex gap-4";
  checksWrap.style.marginBottom = "16px";

  const subLbl = document.createElement("label");
  subLbl.className = "checkbox-inline";
  const subIn = document.createElement("input");
  subIn.type = "checkbox";
  subIn.checked = Boolean(site.includeSubdomains);
  const subTxt = document.createElement("span");
  subTxt.textContent = "Include subdomains";
  subLbl.append(subIn, subTxt);

  const relockLbl = document.createElement("label");
  relockLbl.className = "checkbox-inline";
  const relockIn = document.createElement("input");
  relockIn.type = "checkbox";
  relockIn.checked = Boolean(site.relockOnTabClose);
  const relockTxt = document.createElement("span");
  relockTxt.textContent = "Re-lock on tab close";
  relockLbl.append(relockIn, relockTxt);

  checksWrap.append(subLbl, relockLbl);

  const actions = document.createElement("div");
  actions.className = "modal-actions";
  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.className = "btn btn-secondary";
  cancelBtn.textContent = "Cancel";
  const saveBtn = document.createElement("button");
  saveBtn.type = "submit";
  saveBtn.className = "btn btn-primary";
  saveBtn.textContent = "Save Changes";
  actions.append(cancelBtn, saveBtn);

  form.append(
    fDomain.g,
    fPath.g,
    fExempt.g,
    fDuration.g,
    fNote.g,
    checksWrap,
    actions,
  );
  dialog.append(title, form);
  backdrop.appendChild(dialog);
  document.body.appendChild(backdrop);

  cancelBtn.addEventListener("click", () => backdrop.remove());
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await sendPrivilegedMessage(
      MESSAGE_TYPES.UPDATE_PROTECTED_WEBSITE,
      {
        id: site.id,
        updates: {
          domain: fDomain.inp.value,
          pathPrefix: fPath.inp.value,
          exemptPaths: fExempt.inp.value,
          unlockMinutes:
            fDuration.inp.value === "" ? null : Number(fDuration.inp.value),
          note: fNote.inp.value,
          includeSubdomains: subIn.checked,
          relockOnTabClose: relockIn.checked,
        },
      },
    );
    if (res.ok) {
      backdrop.remove();
      showToast("Website rule updated.", "success");
      await refreshAll();
    } else {
      showToast(res.error?.message || "Failed to update rule.", "danger");
    }
  });
}

let accentSaveSeq = 0;
let customAccentTimer = null;

function syncSwatchSelection(activeAccent) {
  const buttons = els.accentSwatches.querySelectorAll(".accent-swatch");
  buttons.forEach((btn) => {
    const isMatch = btn.dataset.accent === activeAccent;
    btn.classList.toggle("active", isMatch);
    btn.setAttribute("aria-checked", String(isMatch));
  });
}

function getDisplayHexForAccent(accentColor, customHex) {
  if (accentColor === "custom" && customHex) return customHex;
  const preset = ACCENT_PALETTE.find((item) => item.id === accentColor);
  return preset ? preset.hex : "#0f62fe";
}

function applyAccentUiState(accentColor, customAccentHex) {
  const nextAppearance = {
    ...(statusData?.appearance || {}),
    accentColor,
    ...(customAccentHex ? { customAccentHex } : {}),
  };
  if (statusData) {
    statusData.appearance = nextAppearance;
  }
  applyAppearance(nextAppearance);
  syncSwatchSelection(accentColor);
  els.appAccent.value = accentColor;
  const displayHex = getDisplayHexForAccent(
    accentColor,
    nextAppearance.customAccentHex,
  );
  els.appAccentPicker.value = displayHex;
  els.appAccentHex.value = displayHex;
}

async function persistAccentSettings(patch) {
  const seq = ++accentSaveSeq;
  const res = await sendMessage(MESSAGE_TYPES.UPDATE_APPEARANCE_SETTINGS, patch);
  if (seq !== accentSaveSeq) return;
  if (res.ok) {
    if (statusData) statusData.appearance = res.data;
    applyAppearance(res.data);
  } else {
    const msg = res.error?.message || "Failed to save accent color.";
    if (msg.toLowerCase().includes("invalid accent color")) {
      showToast(
        "Reload BrowseGuard in edge://extensions or chrome://extensions to update the background service, then try again.",
        "warning",
        5000,
      );
    } else {
      showToast(msg, "danger");
    }
  }
}

async function updateAccentColor(accentColor) {
  if (accentColor === "custom") {
    const hex = /^#[0-9a-fA-F]{6}$/.test(els.appAccentHex.value.trim())
      ? els.appAccentHex.value.trim().toLowerCase()
      : els.appAccentPicker.value.toLowerCase();
    applyAccentUiState("custom", hex);
    await persistAccentSettings({ accentColor: "custom", customAccentHex: hex });
    return;
  }
  applyAccentUiState(accentColor);
  await persistAccentSettings({ accentColor });
}

function handleCustomColorInput(hexValue, immediatePersist = false) {
  const normalized = hexValue.trim().toLowerCase();
  if (!/^#[0-9a-fA-F]{6}$/.test(normalized)) return;
  applyAccentUiState("custom", normalized);
  if (customAccentTimer) {
    clearTimeout(customAccentTimer);
    customAccentTimer = null;
  }
  if (immediatePersist) {
    persistAccentSettings({ accentColor: "custom", customAccentHex: normalized });
  } else {
    customAccentTimer = setTimeout(() => {
      customAccentTimer = null;
      persistAccentSettings({ accentColor: "custom", customAccentHex: normalized });
    }, 120);
  }
}

function renderAccentSwatches(activeAccent) {
  if (els.accentSwatches.childElementCount === ACCENT_PALETTE.length) {
    syncSwatchSelection(activeAccent);
    return;
  }
  els.accentSwatches.textContent = "";
  for (const item of ACCENT_PALETTE) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.dataset.accent = item.id;
    btn.className = `accent-swatch${item.id === activeAccent ? " active" : ""}`;
    btn.style.backgroundColor = item.hex;
    btn.title = item.label;
    btn.setAttribute("aria-label", item.label);
    btn.setAttribute("role", "radio");
    btn.setAttribute("aria-checked", String(item.id === activeAccent));
    btn.addEventListener("click", () => updateAccentColor(item.id));
    els.accentSwatches.appendChild(btn);
  }
}

function renderAppearance(data) {
  const activeAccent = data.appearance.accentColor || "blue";
  const customHex = data.appearance.customAccentHex || "#0f62fe";
  els.appTheme.value = data.appearance.theme || "system";
  els.appAccent.value = activeAccent;
  renderAccentSwatches(activeAccent);
  const displayHex = getDisplayHexForAccent(activeAccent, customHex);
  els.appAccentPicker.value = displayHex;
  els.appAccentHex.value = displayHex;
  els.appAnimations.checked = data.appearance.animationsEnabled !== false;
  els.appStealth.checked = Boolean(data.appearance.stealthMode);
  els.appGreeting.value = data.appearance.lockGreeting || "";
}

function getLogFilterPayload() {
  return {
    search: els.logsSearch.value,
    eventType: els.logsEventFilter.value,
    status: els.logsStatusFilter.value,
    dateFrom: els.logsDateFrom.value || null,
    dateTo: els.logsDateTo.value || null,
    page: logsPage,
    pageSize: logsPageSize,
  };
}

async function sendPrivilegedMessage(type, payload = {}) {
  const res = await sendMessage(type, payload);
  if (!res.ok && res.error?.code === "UNAUTHORIZED") {
    await refreshAll();
  }
  return res;
}

async function loadLogs() {
  const res = await sendMessage(
    MESSAGE_TYPES.GET_ACTIVITY_LOGS,
    getLogFilterPayload(),
  );
  if (!res.ok) {
    showToast(res.error?.message || "Unable to load activity logs.", "danger");
    return;
  }
  const { items, totalItems, totalPages, page } = res.data;
  logsPage = page;
  renderLogsTable(els.logsTableContainer, items);
  els.logsCountInfo.textContent = `${totalItems} matching event(s)`;
  els.logsPageInfo.textContent = `Page ${page} of ${totalPages}`;
  els.logsPrevBtn.disabled = page <= 1;
  els.logsNextBtn.disabled = page >= totalPages;
}

async function refreshAll() {
  const res = await sendMessage(MESSAGE_TYPES.GET_STATUS);
  if (!res.ok || !res.data) {
    showToast(res.error?.message || "Unable to load settings.", "danger");
    return;
  }

  statusData = res.data;
  applyAppearance(statusData.appearance);

  const state = statusData.auth.effectiveState;
  if (state === AUTH_STATES.UNCONFIGURED) {
    window.location.replace(getExtensionUrl(EXTENSION_PAGES.SETUP));
    return;
  }
  if (state === AUTH_STATES.LOCKED || state === AUTH_STATES.COOLDOWN) {
    window.location.replace(
      getExtensionUrl(`${EXTENSION_PAGES.LOCK}?mode=browser`),
    );
    return;
  }

  const needsReauth = !statusData.auth.sensitiveAuthenticated;
  els.reauthOverlay.classList.toggle("hidden", !needsReauth);
  if (needsReauth) {
    els.reauthPassword.focus();
    return;
  }

  renderOverview(statusData);
  renderGeneral(statusData);
  await renderSecurity(statusData);
  renderSchedules(statusData);
  renderWebsites(statusData);
  renderAppearance(statusData);
}

// Navigation & keyboard shortcuts Alt+1..9
navButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    const sec = btn.dataset.section;
    window.location.hash = sec;
    switchSection(sec);
  });
});

document.addEventListener("keydown", (e) => {
  if (e.altKey && !e.ctrlKey && !e.shiftKey && e.key >= "1" && e.key <= "9") {
    const idx = Number(e.key) - 1;
    const sec = SECTION_ORDER[idx];
    if (sec) {
      e.preventDefault();
      window.location.hash = sec;
      switchSection(sec);
    }
  }
});

document.getElementById("ov-view-all-logs").addEventListener("click", () => {
  window.location.hash = "activity-logs";
  switchSection("activity-logs");
});

els.ovDismissTamper.addEventListener("click", async () => {
  const res = await sendMessage(MESSAGE_TYPES.DISMISS_SECURITY_ALERT);
  if (res.ok) {
    els.ovTamperAlert.classList.add("hidden");
  }
});

document
  .getElementById("btn-run-benchmark")
  .addEventListener("click", async (e) => {
    e.target.disabled = true;
    await renderDiagnostics(true);
    e.target.disabled = false;
    showToast("PBKDF2 600,000-iteration benchmark complete.", "success");
  });

document.getElementById("btn-open-guide").addEventListener("click", () => {
  chrome.tabs.create({
    url: getExtensionUrl(EXTENSION_PAGES.GUIDE),
    active: true,
  });
});

document
  .getElementById("btn-about-open-guide")
  .addEventListener("click", () => {
    chrome.tabs.create({
      url: getExtensionUrl(EXTENSION_PAGES.GUIDE),
      active: true,
    });
  });

document.getElementById("btn-lock-now").addEventListener("click", async () => {
  await sendMessage(MESSAGE_TYPES.LOCK_BROWSER, {
    reason: LOCK_REASONS.MANUAL,
  });
});

document.getElementById("btn-panic-now").addEventListener("click", async () => {
  await sendMessage(MESSAGE_TYPES.PANIC_LOCK);
});

// Reauth gate
els.reauthForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  els.reauthError.classList.add("hidden");
  const pw = els.reauthPassword.value;
  const res = await sendMessage(MESSAGE_TYPES.VERIFY_SENSITIVE_AUTH, {
    password: pw,
  });
  els.reauthPassword.value = "";

  if (!res.ok) {
    els.reauthError.textContent = res.error?.message || "Verification failed.";
    els.reauthError.classList.remove("hidden");
    return;
  }

  if (res.data.verified) {
    els.reauthOverlay.classList.add("hidden");
    await refreshAll();
    if (!sections.get("activity-logs").classList.contains("hidden")) {
      await loadLogs();
    }
  } else {
    els.reauthError.textContent =
      res.data.cooldownUntil > Date.now()
        ? `Too many failed attempts. Wait ${res.data.cooldownSeconds} seconds.`
        : `Incorrect password. ${res.data.remainingAttempts} attempt(s) remaining.`;
    els.reauthError.classList.remove("hidden");
  }
});

// General settings
els.genTimeoutPreset.addEventListener("change", () => {
  const isCustom = els.genTimeoutPreset.value === "custom";
  els.genTimeoutCustom.classList.toggle("hidden", !isCustom);
});

document
  .getElementById("btn-open-shortcuts")
  .addEventListener("click", async () => {
    try {
      await chrome.tabs.create({
        url: "chrome://extensions/shortcuts",
        active: true,
      });
    } catch {
      showToast(
        "Open your browser Extensions > Keyboard Shortcuts page to customize.",
        "info",
      );
    }
  });

document
  .getElementById("btn-save-general")
  .addEventListener("click", async () => {
    const presetVal = els.genTimeoutPreset.value;
    const inactivityTimeoutMinutes =
      presetVal === "custom"
        ? Number(els.genTimeoutCustom.value)
        : Number(presetVal);

    const res = await sendPrivilegedMessage(
      MESSAGE_TYPES.UPDATE_SECURITY_SETTINGS,
      {
        lockOnStartup: els.genStartup.checked,
        dedicatedLockWindow: els.genDedicatedWin.checked,
        autoLockEnabled: els.genAutolock.checked,
        inactivityTimeoutMinutes,
        customTimeoutMinutes:
          presetVal === "custom"
            ? inactivityTimeoutMinutes
            : statusData.security.customTimeoutMinutes,
        autoLockGraceSeconds: Number(els.genGraceSec.value),
        lockOnOsLock: els.genOslock.checked,
        lockOnFocusLoss: els.genFocusloss.checked,
        restoreTabsOnUnlock: els.genRestore.checked,
        lockInternalHistory: els.genLockHistory.checked,
        lockInternalBookmarks: els.genLockBookmarks.checked,
        lockInternalDownloads: els.genLockDownloads.checked,
        lockInternalSettings: els.genLockSettings.checked,
      },
    );

    if (res.ok) {
      showToast("General settings saved.", "success");
      await refreshAll();
    } else {
      showToast(res.error?.message || "Unable to save settings.", "danger");
    }
  });

// Security section
els.secNewPw.addEventListener("input", () => {
  renderPasswordStrength(els.secNewPw.value, secStrengthEls);
});

document
  .getElementById("change-pw-form")
  .addEventListener("submit", async (e) => {
    e.preventDefault();
    const currentPassword = els.secCurrentPw.value;
    const newPassword = els.secNewPw.value;
    const confirmPassword = els.secConfirmPw.value;

    const strength = evaluatePasswordStrength(newPassword);
    if (!strength.valid) {
      showToast(strength.errors[0] || "New password is too weak.", "danger");
      return;
    }

    const res = await sendMessage(MESSAGE_TYPES.CHANGE_PASSWORD, {
      currentPassword,
      newPassword,
      confirmPassword,
    });

    els.secCurrentPw.value = "";
    els.secNewPw.value = "";
    els.secConfirmPw.value = "";
    renderPasswordStrength("", secStrengthEls);

    if (res.ok) {
      showToast("Master password updated successfully.", "success");
    } else {
      showToast(res.error?.message || "Unable to update password.", "danger");
    }
  });

document
  .getElementById("pin-setup-form")
  .addEventListener("submit", async (e) => {
    e.preventDefault();
    const currentPassword = els.pinMasterPw.value;
    const pin = els.pinValueInput.value.trim();
    const check = validatePinFormat(pin);
    if (!check.valid) {
      showToast(check.error, "danger");
      return;
    }

    const res = await sendPrivilegedMessage(MESSAGE_TYPES.SET_PIN, {
      currentPassword,
      pin,
    });
    els.pinMasterPw.value = "";
    els.pinValueInput.value = "";
    if (res.ok) {
      showToast("Quick-Unlock PIN saved.", "success");
      await refreshAll();
    } else {
      showToast(res.error?.message || "Unable to save PIN.", "danger");
    }
  });

els.btnRemovePin.addEventListener("click", async () => {
  const currentPassword = els.pinMasterPw.value;
  if (!currentPassword) {
    showToast(
      "Enter your current master password to disable Quick PIN.",
      "warning",
    );
    els.pinMasterPw.focus();
    return;
  }
  const res = await sendPrivilegedMessage(MESSAGE_TYPES.REMOVE_PIN, {
    currentPassword,
  });
  els.pinMasterPw.value = "";
  if (res.ok) {
    showToast("Quick PIN disabled.", "success");
    await refreshAll();
  } else {
    showToast(res.error?.message || "Unable to remove PIN.", "danger");
  }
});

document
  .getElementById("webauthn-form")
  .addEventListener("submit", async (e) => {
    e.preventDefault();
    const currentPassword = els.webauthnMasterPw.value;
    if (!currentPassword) {
      showToast("Enter your master password first.", "warning");
      return;
    }

    try {
      // Use pre-fetched challenge synchronously to preserve browser user activation for Windows Hello
      const challenge =
        prefetchedEnrollChallenge && Date.now() - prefetchedEnrollAt < 90000
          ? prefetchedEnrollChallenge
          : await ensureEnrollChallenge(true);
      prefetchedEnrollChallenge = null;

      if (!challenge) {
        throw new Error("Unable to create passkey challenge.");
      }

      const userId = new Uint8Array(16);
      crypto.getRandomValues(userId);

      const commonPublicKey = {
        challenge: base64UrlToBuffer(challenge),
        user: {
          id: userId,
          name: "browseguard-owner",
          displayName: "BrowseGuard Owner",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          authenticatorAttachment: "platform",
          residentKey: "discouraged",
          requireResidentKey: false,
          userVerification: "required",
        },
        attestation: "none",
        timeout: 60000,
      };

      // Windows Hello (webauthn.dll) rejects chrome-extension:// RP IDs on many Windows builds;
      // Chrome/Edge 122+ allows rp.id = 'localhost' via host_permissions. Fall back if SecurityError.
      let usedRpId = "localhost";
      let credential = null;
      try {
        credential = await navigator.credentials.create({
          publicKey: {
            ...commonPublicKey,
            rp: { id: "localhost", name: "BrowseGuard" },
          },
        });
      } catch (rpErr) {
        if (rpErr && rpErr.name === "SecurityError") {
          usedRpId = null;
          credential = await navigator.credentials.create({
            publicKey: {
              ...commonPublicKey,
              rp: { name: "BrowseGuard" },
            },
          });
        } else {
          throw rpErr;
        }
      }

      if (
        !credential ||
        !credential.response ||
        typeof credential.response.getPublicKey !== "function"
      ) {
        throw new Error("Browser did not return a valid SPKI passkey.");
      }

      const spkiBuf = credential.response.getPublicKey();
      const alg =
        typeof credential.response.getPublicKeyAlgorithm === "function"
          ? credential.response.getPublicKeyAlgorithm()
          : -7;
      if (!spkiBuf || (alg !== -7 && alg !== -257)) {
        throw new Error(
          `Unsupported passkey algorithm (${alg}). Expected ES256 (-7) or RS256 (-257).`,
        );
      }

      const rawTransports =
        typeof credential.response.getTransports === "function"
          ? credential.response.getTransports()
          : ["internal"];
      const transports = rawTransports.includes("internal")
        ? ["internal"]
        : rawTransports;
      let rpIdHashBase64Url = null;
      if (typeof credential.response.getAuthenticatorData === "function") {
        const authData = credential.response.getAuthenticatorData();
        if (authData && authData.byteLength >= 32) {
          rpIdHashBase64Url = bufferToBase64Url(authData.slice(0, 32));
        }
      }

      const regRes = await sendPrivilegedMessage(
        MESSAGE_TYPES.REGISTER_WEBAUTHN,
        {
          currentPassword,
          credentialIdBase64Url: bufferToBase64Url(credential.rawId),
          publicKeySpkiBase64: bufferToBase64(spkiBuf),
          algorithm: alg,
          transports,
          rpId: usedRpId,
          rpIdHashBase64Url,
          label: "Windows Hello / Platform Passkey",
        },
      );

      els.webauthnMasterPw.value = "";
      if (regRes.ok) {
        showToast("Windows Hello / Platform Passkey enrolled.", "success");
        await refreshAll();
      } else {
        showToast(
          regRes.error?.message || "Failed to enroll passkey.",
          "danger",
        );
      }
    } catch (error) {
      els.webauthnMasterPw.value = "";
      ensureEnrollChallenge(true).catch(() => {});
      const errName = error && error.name ? error.name : "Error";
      const errMsg =
        error instanceof Error
          ? error.message
          : "Passkey enrollment cancelled or unsupported.";
      if (errName === "NotAllowedError") {
        showToast(
          "Windows Hello cancelled, timed out, or blocked (check Windows Sign-in PIN/Biometrics or disable conflicting password manager extensions).",
          "danger",
          5500,
        );
      } else if (errName === "SecurityError") {
        showToast(
          `Browser blocked WebAuthn on extension pages (${errName}). Use Master Password or Quick PIN.`,
          "warning",
          5000,
        );
      } else {
        showToast(
          `Biometric enrollment failed (${errName}): ${errMsg}`,
          "danger",
          5000,
        );
      }
    }
  });

els.btnRemoveWebauthn.addEventListener("click", async () => {
  const currentPassword = els.webauthnMasterPw.value;
  if (!currentPassword) {
    showToast(
      "Enter your current master password to remove passkey.",
      "warning",
    );
    els.webauthnMasterPw.focus();
    return;
  }
  const res = await sendPrivilegedMessage(MESSAGE_TYPES.REMOVE_WEBAUTHN, {
    currentPassword,
  });
  els.webauthnMasterPw.value = "";
  if (res.ok) {
    showToast("Passkey removed.", "success");
    await refreshAll();
  } else {
    showToast(res.error?.message || "Unable to remove passkey.", "danger");
  }
});

document
  .getElementById("regen-key-form")
  .addEventListener("submit", async (e) => {
    e.preventDefault();
    const currentPassword = els.regenPwInput.value;
    const res = await sendMessage(MESSAGE_TYPES.REGENERATE_RECOVERY_KEY, {
      currentPassword,
    });
    els.regenPwInput.value = "";

    if (res.ok) {
      lastRegenKey = res.data.recoveryKey;
      els.regenKeyCode.textContent = lastRegenKey;
      els.regenKeyResult.classList.remove("hidden");
      showToast("Recovery key regenerated. Save it securely now.", "success");
    } else {
      showToast(
        res.error?.message || "Unable to regenerate recovery key.",
        "danger",
      );
    }
  });

document
  .getElementById("btn-copy-regen")
  .addEventListener("click", async () => {
    if (!lastRegenKey) return;
    try {
      await navigator.clipboard.writeText(lastRegenKey);
      showToast("Recovery key copied.", "success");
    } catch {
      showToast("Clipboard unavailable. Use Download .txt.", "warning");
    }
  });

document.getElementById("btn-dl-regen").addEventListener("click", () => {
  if (!lastRegenKey) return;
  downloadTextFile(
    "browseguard-recovery-key.txt",
    `BrowseGuard Recovery Key\nGenerated: ${new Date().toISOString()}\n\n${lastRegenKey}\n`,
  );
});

document
  .getElementById("btn-save-security")
  .addEventListener("click", async () => {
    const res = await sendPrivilegedMessage(
      MESSAGE_TYPES.UPDATE_SECURITY_SETTINGS,
      {
        maxFailedAttempts: Number(els.secMaxAttempts.value),
        pinMaxAttempts: Number(els.secPinAttempts.value),
        baseCooldownSeconds: Number(els.secCooldownSec.value),
        progressiveCooldown: els.secProgressive.checked,
        sensitiveActionAuth: els.secSensitiveAuth.checked,
      },
    );
    if (res.ok) {
      showToast("Security policy updated.", "success");
      await refreshAll();
    } else {
      showToast(
        res.error?.message || "Failed to update security policy.",
        "danger",
      );
    }
  });

// Schedules
document
  .getElementById("btn-save-schedules")
  .addEventListener("click", async () => {
    const res = await sendPrivilegedMessage(MESSAGE_TYPES.UPDATE_SCHEDULES, {
      browserScheduleEnabled: els.schBrowserEnabled.checked,
      browserDays: getSelectedDays(els.schBrowserDays),
      browserStartTime: els.schBrowserStart.value,
      browserEndTime: els.schBrowserEnd.value,
      websiteScheduleEnabled: els.schWebsiteEnabled.checked,
      websiteDays: getSelectedDays(els.schWebsiteDays),
      websiteStartTime: els.schWebsiteStart.value,
      websiteEndTime: els.schWebsiteEnd.value,
    });
    if (res.ok) {
      showToast("Schedules saved.", "success");
      await refreshAll();
    } else {
      showToast(res.error?.message || "Failed to save schedules.", "danger");
    }
  });

// Protected websites
document
  .getElementById("btn-save-site-duration")
  .addEventListener("click", async () => {
    const res = await sendPrivilegedMessage(
      MESSAGE_TYPES.UPDATE_SECURITY_SETTINGS,
      {
        websiteUnlockMinutes: Number(els.siteUnlockMinutes.value),
      },
    );
    if (res.ok) {
      showToast("Website unlock duration saved.", "success");
      await refreshAll();
    } else {
      showToast(res.error?.message || "Invalid duration.", "danger");
    }
  });

document
  .getElementById("btn-clear-site-auth")
  .addEventListener("click", async () => {
    const res = await sendPrivilegedMessage(
      MESSAGE_TYPES.CLEAR_WEBSITE_AUTHORIZATIONS,
    );
    if (res.ok) {
      showToast("Temporary website authorizations revoked.", "success");
    } else {
      showToast(
        res.error?.message || "Unable to revoke authorizations.",
        "danger",
      );
    }
  });

document.querySelectorAll(".pack-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const res = await sendPrivilegedMessage(MESSAGE_TYPES.ADD_WEBSITE_PACK, {
      packKey: btn.dataset.pack,
    });
    if (res.ok) {
      showToast(
        `${res.data.packLabel}: added ${res.data.addedCount} rule(s), skipped ${res.data.skippedCount}.`,
        "success",
      );
      await refreshAll();
    } else {
      showToast(res.error?.message || "Unable to add category pack.", "danger");
    }
  });
});

document
  .getElementById("add-site-form")
  .addEventListener("submit", async (e) => {
    e.preventDefault();
    const domain = els.siteDomainInput.value;
    if (!normalizeDomain(domain)) {
      showToast("Enter a valid domain name (e.g., example.com).", "danger");
      return;
    }
    const durationVal = els.siteDurationOverride.value.trim();
    const res = await sendPrivilegedMessage(
      MESSAGE_TYPES.ADD_PROTECTED_WEBSITE,
      {
        domain,
        pathPrefix: els.sitePathInput.value,
        exemptPaths: els.siteExemptInput.value,
        note: els.siteNoteInput.value,
        unlockMinutes: durationVal ? Number(durationVal) : null,
        includeSubdomains: els.siteSubdomainsInput.checked,
        relockOnTabClose: els.siteRelockClose.checked,
        enabled: true,
      },
    );
    if (res.ok) {
      els.siteDomainInput.value = "";
      els.sitePathInput.value = "";
      els.siteExemptInput.value = "";
      els.siteNoteInput.value = "";
      els.siteDurationOverride.value = "";
      els.siteRelockClose.checked = false;
      showToast(
        `Protected rule added for ${res.data.domain}${res.data.pathPrefix || ""}.`,
        "success",
      );
      await refreshAll();
    } else {
      showToast(res.error?.message || "Unable to add website rule.", "danger");
    }
  });

els.siteSearch.addEventListener(
  "input",
  () => statusData && renderWebsites(statusData),
);
els.siteFilter.addEventListener(
  "change",
  () => statusData && renderWebsites(statusData),
);

// Appearance
document.getElementById("btn-preview-lock").addEventListener("click", () => {
  chrome.tabs.create({
    url: getExtensionUrl(`${EXTENSION_PAGES.LOCK}?mode=preview`),
    active: true,
  });
});

els.appTheme.addEventListener("change", async () => {
  const theme = els.appTheme.value;
  if (statusData && statusData.appearance) {
    statusData.appearance.theme = theme;
    applyAppearance(statusData.appearance);
  }
  const res = await sendMessage(MESSAGE_TYPES.UPDATE_APPEARANCE_SETTINGS, {
    theme,
  });
  if (res.ok) {
    if (statusData) statusData.appearance = res.data;
    applyAppearance(res.data);
    showToast("Theme updated.", "success");
  }
});

els.appAccent.addEventListener("change", async () => {
  await updateAccentColor(els.appAccent.value);
});

els.appAccentPicker.addEventListener("input", () => {
  handleCustomColorInput(els.appAccentPicker.value, false);
});

els.appAccentPicker.addEventListener("change", () => {
  handleCustomColorInput(els.appAccentPicker.value, true);
});

els.appAccentHex.addEventListener("input", () => {
  const raw = els.appAccentHex.value.trim();
  if (/^#[0-9a-fA-F]{6}$/.test(raw)) {
    handleCustomColorInput(raw, false);
  }
});

els.appAccentHex.addEventListener("change", () => {
  const raw = els.appAccentHex.value.trim();
  if (/^#[0-9a-fA-F]{6}$/.test(raw)) {
    handleCustomColorInput(raw, true);
  } else {
    showToast("Enter a valid 6-digit hex color (e.g., #0f62fe).", "warning");
    const fallback = getDisplayHexForAccent(
      statusData?.appearance?.accentColor || "blue",
      statusData?.appearance?.customAccentHex,
    );
    els.appAccentHex.value = fallback;
  }
});

els.appAnimations.addEventListener("change", async () => {
  const res = await sendMessage(MESSAGE_TYPES.UPDATE_APPEARANCE_SETTINGS, {
    animationsEnabled: els.appAnimations.checked,
  });
  if (res.ok) {
    applyAppearance(res.data);
    showToast("Animation preference updated.", "success");
  }
});

els.appStealth.addEventListener("change", async () => {
  const res = await sendMessage(MESSAGE_TYPES.UPDATE_APPEARANCE_SETTINGS, {
    stealthMode: els.appStealth.checked,
  });
  if (res.ok) {
    showToast("Stealth lock screen preference saved.", "success");
  }
});

document
  .getElementById("btn-save-greeting")
  .addEventListener("click", async () => {
    const res = await sendMessage(MESSAGE_TYPES.UPDATE_APPEARANCE_SETTINGS, {
      lockGreeting: els.appGreeting.value,
    });
    if (res.ok) {
      showToast("Custom lock screen greeting saved.", "success");
    } else {
      showToast(res.error?.message || "Unable to save greeting.", "danger");
    }
  });

// Activity logs
[
  els.logsSearch,
  els.logsEventFilter,
  els.logsStatusFilter,
  els.logsDateFrom,
  els.logsDateTo,
].forEach((control) => {
  control.addEventListener("change", () => {
    logsPage = 1;
    loadLogs();
  });
});
els.logsSearch.addEventListener("input", () => {
  logsPage = 1;
  loadLogs();
});
els.logsPrevBtn.addEventListener("click", () => {
  if (logsPage > 1) {
    logsPage -= 1;
    loadLogs();
  }
});
els.logsNextBtn.addEventListener("click", () => {
  logsPage += 1;
  loadLogs();
});

async function handleExportLogs(format) {
  const res = await sendPrivilegedMessage(MESSAGE_TYPES.EXPORT_ACTIVITY_LOGS, {
    format,
    filters: getLogFilterPayload(),
  });
  if (res.ok) {
    downloadTextFile(res.data.filename, res.data.content, res.data.mimeType);
    showToast(`Activity logs exported as ${format.toUpperCase()}.`, "success");
  } else {
    showToast(res.error?.message || "Unable to export logs.", "danger");
  }
}

document
  .getElementById("btn-export-logs-json")
  .addEventListener("click", () => handleExportLogs("json"));
document
  .getElementById("btn-export-logs-csv")
  .addEventListener("click", () => handleExportLogs("csv"));

document
  .getElementById("btn-clear-logs")
  .addEventListener("click", async () => {
    const ok = await showConfirmDialog({
      title: "Clear Security Activity Logs",
      message:
        "This will permanently delete all local activity log records. Continue?",
      confirmText: "Clear Logs",
      danger: true,
    });
    if (!ok) return;

    const res = await sendPrivilegedMessage(MESSAGE_TYPES.CLEAR_ACTIVITY_LOGS);
    if (res.ok) {
      showToast("Activity logs cleared.", "success");
      logsPage = 1;
      await loadLogs();
    } else {
      showToast(res.error?.message || "Unable to clear logs.", "danger");
    }
  });

// Backup & Restore
document
  .getElementById("btn-export-settings")
  .addEventListener("click", async () => {
    const res = await sendPrivilegedMessage(MESSAGE_TYPES.EXPORT_SETTINGS);
    if (res.ok) {
      const filename = `browseguard-settings-v${res.data.schemaVersion}-${new Date().toISOString().slice(0, 10)}.json`;
      downloadTextFile(
        filename,
        JSON.stringify(res.data, null, 2),
        "application/json;charset=utf-8",
      );
      showToast("Non-sensitive settings exported.", "success");
    } else {
      showToast(res.error?.message || "Unable to export settings.", "danger");
    }
  });

document
  .getElementById("btn-export-encrypted")
  .addEventListener("click", async () => {
    const passphrase = els.encExportPassphrase.value;
    if (!passphrase || passphrase.length < 8) {
      showToast(
        "Enter an export passphrase of at least 8 characters.",
        "warning",
      );
      return;
    }
    const res = await sendPrivilegedMessage(
      MESSAGE_TYPES.EXPORT_ENCRYPTED_SETTINGS,
      { passphrase },
    );
    els.encExportPassphrase.value = "";
    if (res.ok) {
      const filename = `browseguard-backup-${new Date().toISOString().slice(0, 10)}.bgenc.json`;
      downloadTextFile(
        filename,
        JSON.stringify(res.data, null, 2),
        "application/json;charset=utf-8",
      );
      showToast("Encrypted AES-256-GCM backup exported.", "success");
    } else {
      showToast(
        res.error?.message || "Unable to export encrypted backup.",
        "danger",
      );
    }
  });

document
  .getElementById("btn-import-settings")
  .addEventListener("click", async () => {
    const file = els.importFileInput.files && els.importFileInput.files[0];
    if (!file) {
      showToast("Please select a JSON configuration file first.", "warning");
      return;
    }

    const text = await file.text();
    const parsed = safeJsonParse(text);
    if (!parsed.ok || !parsed.value || typeof parsed.value !== "object") {
      showToast("Malformed JSON file. Import aborted.", "danger");
      return;
    }

    const isEncrypted = parsed.value.format === "BrowseGuardEncryptedBackup";
    let res;

    if (isEncrypted) {
      const passphrase = await promptPassphraseModal(
        "Decrypt Encrypted Backup",
        "Enter the passphrase used when this encrypted backup was created.",
      );
      if (!passphrase) {
        els.importFileInput.value = "";
        return;
      }
      res = await sendPrivilegedMessage(
        MESSAGE_TYPES.IMPORT_ENCRYPTED_SETTINGS,
        {
          envelope: parsed.value,
          passphrase,
        },
      );
    } else {
      const ok = await showConfirmDialog({
        title: "Import Settings Backup",
        message:
          "Importing will overwrite current security preferences, schedules, theme, and protected website rules.",
        confirmText: "Import Settings",
      });
      if (!ok) return;
      res = await sendPrivilegedMessage(MESSAGE_TYPES.IMPORT_SETTINGS, {
        config: parsed.value,
      });
    }

    els.importFileInput.value = "";
    if (res.ok) {
      showToast("Settings imported successfully.", "success");
      await refreshAll();
    } else {
      showToast(res.error?.message || "Invalid configuration file.", "danger");
    }
  });

document
  .getElementById("btn-reset-settings")
  .addEventListener("click", async () => {
    const ok = await showConfirmDialog({
      title: "Reset Settings to Defaults",
      message:
        "Reset all security preferences, schedules, theme, and protected websites to defaults? Your master password will be kept.",
      confirmText: "Reset Settings",
      danger: true,
    });
    if (!ok) return;

    const res = await sendPrivilegedMessage(MESSAGE_TYPES.RESET_SETTINGS);
    if (res.ok) {
      showToast("Settings reset to defaults.", "success");
      await refreshAll();
    } else {
      showToast(res.error?.message || "Unable to reset settings.", "danger");
    }
  });

bindPasswordToggle(els.reauthPassword, els.reauthToggle);
bindPasswordToggle(
  els.secCurrentPw,
  document.getElementById("toggle-sec-current"),
);
bindPasswordToggle(els.secNewPw, document.getElementById("toggle-sec-new"));
bindPasswordToggle(
  els.secConfirmPw,
  document.getElementById("toggle-sec-confirm"),
);
watchAppearanceChanges();

if (
  typeof chrome !== "undefined" &&
  chrome.storage &&
  chrome.storage.onChanged
) {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (
      area === "session" &&
      ("lockState" in changes ||
        "isAuthenticated" in changes ||
        "sensitiveVerifiedAt" in changes)
    ) {
      refreshAll();
    }
  });
}

const initialHash = window.location.hash.replace("#", "");
if (initialHash) {
  switchSection(initialHash);
}
refreshAll();
