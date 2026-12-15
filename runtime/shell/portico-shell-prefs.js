import { bus } from "@portico/bus-replay";
import { initOfflineQueue } from "@portico/offline-queue";
import {
  escapeHtml,
  getActivePrincipal,
  resolveTenantBadge,
  showToast,
  syncUrlParamsDebounced,
} from "./portico-shell-core.js";

const TENANT_COOKIE_MAX_AGE_SECS = 86_400;
const MAX_PINNED_ITEMS = 12;
const PRESENCE_HEARTBEAT_INTERVAL_MS = 12_000;

/**
 * Wire display preferences (theme, density, tenant, locale), collapsible sidebar rail,
 * pinned/recent screens, Zen mode, keyboard shortcuts dialog, health status pill, and Valkey sync.
 */
export function wirePreferencesAndShellUx(config = {}, porticoI18n = window.__porticoI18n) {
  const principal = getActivePrincipal(config);
  const PREFS_KEY = `portico.prefs.v2.${principal || "default"}`;
  const activePath = document.documentElement.dataset.activePath || window.location.pathname;
  const shellEl = document.querySelector(".portico-shell");
  const sideNav = document.getElementById("portico-side-nav");
  const railToggleBtn = document.getElementById("btn-rail-toggle");
  const railCheckbox = document.getElementById("pref-rail-collapsed");
  const pinCurrentBtn = document.getElementById("btn-pin-current");
  const pinsContainer = document.getElementById("portico-pinned-recents-rail");
  const zenToggleBtn = document.getElementById("btn-zen-toggle");
  const zenExitBtn = document.getElementById("portico-zen-exit-pill");
  const syncStatusEl = document.getElementById("prefs-sync-status");
  const defaultTenant = config.defaultTenant || "production";
  const urlTenant = new URLSearchParams(window.location.search).get("tenant")?.trim() || "";
  const serverTenant =
    urlTenant || document.documentElement.dataset.tenantId?.trim() || defaultTenant;

  const defaultPrefs = () => ({
    theme: "system",
    density: "comfortable",
    tenant: defaultTenant,
    locale: "en-US",
    timezone: "America/New_York",
    default_catalog_density: "compact",
    default_marketplace_view: "table",
    default_home_tab: "overview",
    sidebar_collapsed: false,
    notify_mentions: true,
    notify_email_digest: false,
    pinned: [],
    recents: [],
  });

  let prefs = defaultPrefs();
  try {
    const raw = JSON.parse(localStorage.getItem(PREFS_KEY) || "null");
    if (raw && typeof raw === "object") {
      prefs = { ...defaultPrefs(), ...raw };
    }
  } catch {
    prefs = defaultPrefs();
  }
  // Never let a stale localStorage tenant override the authoritative SSR tenant of this document;
  // otherwise client API calls (workflow tasks, catalog assets) query the wrong tenant and 404.
  prefs.tenant = serverTenant;

  const applyThemeAndDensity = () => {
    const html = document.documentElement;
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (prefs.theme && prefs.theme !== "system") {
      html.dataset.theme = prefs.theme;
      if (meta) meta.content = prefs.theme === "light" ? "light" : "dark";
    } else {
      delete html.dataset.theme;
      if (meta) meta.content = "light dark";
    }
    html.dataset.density = prefs.density || "comfortable";
    const tenant = prefs.tenant || defaultTenant;
    if (tenant && tenant !== defaultTenant) {
      html.dataset.tenant = tenant;
    } else {
      delete html.dataset.tenant;
    }
    html.dataset.tenantId = tenant;
    const locale = prefs.locale || "en-US";
    porticoI18n?.setLocale?.(locale);

    const tenantBadge = document.getElementById("portico-tenant-badge");
    if (tenantBadge) {
      const badge = resolveTenantBadge(tenant, config);
      if (badge.visible) {
        tenantBadge.textContent = badge.label;
        tenantBadge.className = badge.badgeClass;
        tenantBadge.hidden = false;
      } else {
        tenantBadge.hidden = true;
      }
    }

    document.querySelectorAll("[data-pref-theme]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.getAttribute("data-pref-theme") === prefs.theme);
    });
    document.querySelectorAll("[data-pref-density]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.getAttribute("data-pref-density") === prefs.density);
    });
    document.querySelectorAll("[data-pref-tenant]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.getAttribute("data-pref-tenant") === tenant);
    });
    document.querySelectorAll("[data-pref-locale]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.getAttribute("data-pref-locale") === locale);
    });
    // Propagate theme explicitly to embedded iframes (Safari does not inherit iframe color-scheme).
    document.querySelectorAll("portico-iframe-slot iframe").forEach((fr) => {
      try {
        fr.contentWindow?.postMessage(
          { topic: "portico.event.v1.theme_changed", detail: { theme: prefs.theme } },
          window.location.origin,
        );
      } catch {
        /* ignore */
      }
    });
  };

  const applyRailState = () => {
    const collapsed = Boolean(prefs.sidebar_collapsed);
    if (collapsed) {
      document.documentElement.dataset.railCollapsed = "true";
    } else {
      delete document.documentElement.dataset.railCollapsed;
    }
    shellEl?.classList.toggle("is-rail-collapsed", collapsed);
    sideNav?.classList.toggle("is-collapsed", collapsed);
    if (railToggleBtn) {
      const iconId = collapsed ? "#portico-ic-chevron-right" : "#portico-ic-chevron-left";
      railToggleBtn.innerHTML = `<svg class="portico-icon" width="15" height="15" aria-hidden="true"><use href="${iconId}"/></svg>`;
      railToggleBtn.setAttribute(
        "aria-label",
        collapsed ? "Expand sidebar (Cmd+B)" : "Collapse sidebar (Cmd+B)",
      );
      railToggleBtn.setAttribute("aria-expanded", String(!collapsed));
    }
    if (railCheckbox) railCheckbox.checked = collapsed;
  };

  const renderPinsAndRecents = () => {
    if (!pinsContainer) return;
    const pinned = Array.isArray(prefs.pinned) ? prefs.pinned : [];
    const isPinned = pinned.some((p) => p.href === activePath);
    if (pinCurrentBtn) {
      pinCurrentBtn.classList.toggle("is-pinned", isPinned);
      pinCurrentBtn.setAttribute("aria-pressed", String(isPinned));
      pinCurrentBtn.title = isPinned ? "Unpin current screen" : "Pin current screen to sidebar";
    }
    if (pinned.length === 0) {
      pinsContainer.hidden = true;
      pinsContainer.innerHTML = "";
      return;
    }
    pinsContainer.hidden = false;
    const mkHref = (href) => {
      if (!principal || href.includes("principal=")) return href;
      const sep = href.includes("?") ? "&" : "?";
      return `${href}${sep}principal=${encodeURIComponent(principal)}`;
    };
    const pinSvg = `<svg class="portico-icon" width="13" height="13" aria-hidden="true"><use href="#portico-ic-pin"/></svg>`;
    let html = `<div class="side-nav-heading">Pinned</div>`;
    html += pinned
      .map(
        (p) => `<div class="side-nav-pin-row">
          <a class="side-nav-pin-link" href="${escapeHtml(mkHref(p.href))}" style="display:inline-flex;align-items:center;gap:7px;">${pinSvg}<span>${escapeHtml(p.label)}</span></a>
          <button type="button" class="side-nav-unpin" data-unpin-id="${escapeHtml(p.id)}" aria-label="Unpin ${escapeHtml(p.label)}" title="Unpin">×</button>
        </div>`,
      )
      .join("");
    pinsContainer.innerHTML = html;
  };

  const buildPrefsQuery = () => {
    const params = new URLSearchParams();
    if (principal) params.set("principal", principal);
    if (serverTenant && serverTenant !== defaultTenant) params.set("tenant", serverTenant);
    const qs = params.toString();
    return qs ? `?${qs}` : "";
  };

  const syncProfileFormFromPrefs = () => {
    const form = document.getElementById("portico-profile-prefs-form");
    if (!form) return;
    const setVal = (name, val) => {
      const el = form.elements.namedItem(name);
      if (el && "value" in el && val !== undefined && val !== null) el.value = String(val);
    };
    const setChk = (name, val) => {
      const el = form.elements.namedItem(name);
      if (el && "checked" in el) el.checked = Boolean(val);
    };
    setVal("theme", prefs.theme);
    setVal("density", prefs.density);
    setVal("locale", prefs.locale);
    setVal("timezone", prefs.timezone);
    setVal("default_catalog_density", prefs.default_catalog_density);
    setVal("default_marketplace_view", prefs.default_marketplace_view);
    setVal("default_home_tab", prefs.default_home_tab);
    setChk("sidebar_collapsed", prefs.sidebar_collapsed);
    setChk("notify_mentions", prefs.notify_mentions);
    setChk("notify_email_digest", prefs.notify_email_digest);
  };

  const savePrefs = (remote = true) => {
    window.__porticoUserPrefs = { ...prefs };
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
    } catch {
      /* ignore */
    }
    if (!remote || document.documentElement.dataset.readOnly === "true") {
      return Promise.resolve({ ok: true, localOnly: true });
    }
    if (syncStatusEl) syncStatusEl.textContent = "Saving…";
    const qs = buildPrefsQuery();
    return fetch(`/api/user/preferences${qs}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(prefs),
    })
      .then(async (r) => {
        const uiDebug = document.documentElement?.dataset?.portalUiDebug === "true";
        const body = await r.json().catch(() => null);
        if (r.ok && body?.preferences) {
          prefs = { ...prefs, ...body.preferences, tenant: serverTenant };
          window.__porticoUserPrefs = { ...prefs };
          try {
            localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
          } catch {
            /* ignore */
          }
          syncProfileFormFromPrefs();
        }
        if (syncStatusEl) {
          syncStatusEl.textContent = r.ok ? (uiDebug ? "Persisted" : "Saved") : "Local only";
        }
        return { ok: r.ok, body };
      })
      .catch(() => {
        if (syncStatusEl) syncStatusEl.textContent = "Local only";
        return { ok: false };
      });
  };

  // Auto-record current screen in Recents
  const pageHeading =
    document.querySelector(".portico-breadcrumbs .bc-current")?.textContent?.trim() || activePath;
  const recents = Array.isArray(prefs.recents)
    ? prefs.recents.filter((r) => r.href !== activePath)
    : [];
  recents.unshift({ id: `rec-${activePath}`, label: pageHeading, href: activePath, kind: "screen" });
  prefs.recents = recents.slice(0, 8);

  document.querySelectorAll("[data-pref-theme]").forEach((btn) => {
    btn.addEventListener("click", () => {
      prefs.theme = btn.getAttribute("data-pref-theme") || "system";
      applyThemeAndDensity();
      savePrefs(true);
      showToast(`Theme set to ${prefs.theme}`);
    });
  });

  document.querySelectorAll("[data-pref-density]").forEach((btn) => {
    btn.addEventListener("click", () => {
      prefs.density = btn.getAttribute("data-pref-density") || "comfortable";
      applyThemeAndDensity();
      savePrefs(true);
      showToast(`Density set to ${prefs.density}`);
    });
  });

  const navigateForTenantChange = (nextTenant) => {
    try {
      const targetUrl = new URL(window.location.href);
      if (nextTenant && nextTenant !== defaultTenant) {
        targetUrl.searchParams.set("tenant", nextTenant);
      } else {
        targetUrl.searchParams.delete("tenant");
      }
      // Workflow instance detail IDs are tenant-scoped; land on the new tenant's console cleanly.
      if (/^\/workflows\/[^/]+/.test(targetUrl.pathname)) {
        targetUrl.pathname = "/workflows";
      }
      window.location.assign(`${targetUrl.pathname}${targetUrl.search}${targetUrl.hash}`);
    } catch {
      window.location.reload();
    }
  };

  document.querySelectorAll("[data-pref-tenant]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const nextTenant = btn.getAttribute("data-pref-tenant") || defaultTenant;
      const prevTenant = prefs.tenant || serverTenant;
      prefs.tenant = nextTenant;
      // Hard tenant isolation wipe: flush prior-tenant replay bus, set portico_tenant cookie, close drawers.
      bus.resetForTenantSwitch(nextTenant);
      document.cookie = `portico_tenant=${encodeURIComponent(nextTenant)}; SameSite=Lax; Path=/; Max-Age=${TENANT_COOKIE_MAX_AGE_SECS}`;
      const copilotDrawer = document.getElementById("portico-copilot-drawer");
      if (copilotDrawer && !copilotDrawer.hidden) {
        copilotDrawer.hidden = true;
        document.body.classList.remove("portico-copilot-open");
      }
      for (const devId of ["portico-dev-harness", "portico-dev-drawer"]) {
        const devDrawer = document.getElementById(devId);
        if (devDrawer && !devDrawer.hidden) {
          devDrawer.hidden = true;
          document.body.classList.remove("portico-dev-open");
        }
      }
      applyThemeAndDensity();
      savePrefs(true);
      showToast(`Switched tenant to ${nextTenant.toUpperCase()} (bus & drawers cleared)`);
      if (nextTenant !== prevTenant) {
        navigateForTenantChange(nextTenant);
      }
    });
  });

  document.querySelectorAll("[data-pref-locale]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const nextLocale = btn.getAttribute("data-pref-locale") || "en-US";
      prefs.locale = nextLocale;
      applyThemeAndDensity();
      savePrefs(true);
      const dir = (porticoI18n?.getDirection?.() || "ltr").toUpperCase();
      showToast(`Locale set to ${nextLocale} (${dir})`);
    });
  });

  const toggleRail = () => {
    prefs.sidebar_collapsed = !prefs.sidebar_collapsed;
    applyRailState();
    savePrefs(true);
  };
  railToggleBtn?.addEventListener("click", toggleRail);
  railCheckbox?.addEventListener("change", () => {
    prefs.sidebar_collapsed = Boolean(railCheckbox.checked);
    applyRailState();
    savePrefs(true);
  });

  pinCurrentBtn?.addEventListener("click", () => {
    const existing = prefs.pinned.find((p) => p.href === activePath);
    if (existing) {
      const prevPin = { ...existing };
      prefs.pinned = prefs.pinned.filter((p) => p.href !== activePath);
      showToast(`Unpinned ${pageHeading}`, {
        undoLabel: "Undo (5s)",
        durationMs: 5000,
        onUndo: () => {
          if (!prefs.pinned.some((p) => p.href === prevPin.href)) {
            prefs.pinned.unshift(prevPin);
            renderPinsAndRecents();
            savePrefs(true);
            showToast(`Restored pin: ${prevPin.label}`);
          }
        },
      });
    } else {
      prefs.pinned.unshift({
        id: `pin-${activePath}`,
        label: pageHeading,
        href: activePath,
        kind: "screen",
      });
      prefs.pinned = prefs.pinned.slice(0, MAX_PINNED_ITEMS);
      showToast(`Pinned ${pageHeading} to sidebar`);
    }
    renderPinsAndRecents();
    savePrefs(true);
  });

  pinsContainer?.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-unpin-id]");
    if (!btn) return;
    const id = btn.getAttribute("data-unpin-id");
    const removedPin = prefs.pinned.find((p) => p.id === id);
    prefs.pinned = prefs.pinned.filter((p) => p.id !== id);
    renderPinsAndRecents();
    savePrefs(true);
    if (removedPin) {
      showToast(`Unpinned ${removedPin.label}`, {
        undoLabel: "Undo (5s)",
        durationMs: 5000,
        onUndo: () => {
          if (!prefs.pinned.some((p) => p.id === removedPin.id)) {
            prefs.pinned.unshift(removedPin);
            renderPinsAndRecents();
            savePrefs(true);
            showToast(`Restored pin: ${removedPin.label}`);
          }
        },
      });
    }
  });

  document.getElementById("btn-prefs-reset")?.addEventListener("click", () => {
    const prevTenant = prefs.tenant || serverTenant;
    prefs = defaultPrefs();
    document.cookie = `portico_tenant=${encodeURIComponent(defaultTenant)}; SameSite=Lax; Path=/; Max-Age=${TENANT_COOKIE_MAX_AGE_SECS}`;
    applyThemeAndDensity();
    applyRailState();
    renderPinsAndRecents();
    savePrefs(true);
    showToast("Display preferences reset to defaults");
    if (prevTenant !== defaultTenant) {
      navigateForTenantChange(defaultTenant);
    }
  });

  // Focus / Zen Mode (`Shift+Z` + `?zen=1`)
  const setZenMode = (enabled, syncUrl = true) => {
    document.body.classList.toggle("portico-zen-mode", enabled);
    zenToggleBtn?.classList.toggle("is-active", enabled);
    zenToggleBtn?.setAttribute("aria-pressed", String(enabled));
    if (syncUrl) {
      syncUrlParamsDebounced({ zen: enabled ? "1" : null }, 50);
    }
  };
  if (new URLSearchParams(window.location.search).get("zen") === "1") {
    setZenMode(true, false);
  }
  zenToggleBtn?.addEventListener("click", () => {
    setZenMode(!document.body.classList.contains("portico-zen-mode"), true);
  });
  zenExitBtn?.addEventListener("click", () => setZenMode(false, true));
  window.addEventListener("keydown", (ev) => {
    const tag = (ev.target?.tagName || "").toLowerCase();
    const editing =
      tag === "input" || tag === "textarea" || tag === "select" || ev.target?.isContentEditable;
    if (
      !editing &&
      ev.shiftKey &&
      !ev.ctrlKey &&
      !ev.metaKey &&
      !ev.altKey &&
      ev.key.toLowerCase() === "z"
    ) {
      ev.preventDefault();
      setZenMode(!document.body.classList.contains("portico-zen-mode"), true);
    } else if (
      !editing &&
      (ev.metaKey || ev.ctrlKey) &&
      !ev.shiftKey &&
      ev.key.toLowerCase() === "b"
    ) {
      ev.preventDefault();
      toggleRail();
    } else if (!editing && !ev.metaKey && !ev.ctrlKey && !ev.altKey && ev.key === "[") {
      ev.preventDefault();
      toggleRail();
    }
  });

  // Wire pinned sidebar footer "Dev Harness" & "Shortcuts (?)" buttons
  document.getElementById("btn-side-dev-harness")?.addEventListener("click", () => {
    document.getElementById("btn-dev-harness-toggle")?.click();
  });
  const shortcutsDialog = document.getElementById("portico-shortcuts-dialog");
  const openShortcuts = () => {
    if (!shortcutsDialog) return;
    if (typeof shortcutsDialog.showModal === "function") {
      if (!shortcutsDialog.open) shortcutsDialog.showModal();
    } else {
      shortcutsDialog.setAttribute("open", "");
    }
  };
  const closeShortcuts = () => {
    if (!shortcutsDialog) return;
    if (typeof shortcutsDialog.close === "function" && shortcutsDialog.open) {
      shortcutsDialog.close();
    } else {
      shortcutsDialog.removeAttribute("open");
    }
  };
  document.getElementById("btn-side-shortcuts")?.addEventListener("click", openShortcuts);
  document.getElementById("btn-shortcuts-close")?.addEventListener("click", closeShortcuts);
  shortcutsDialog?.addEventListener("click", (ev) => {
    if (ev.target === shortcutsDialog) closeShortcuts();
  });
  window.addEventListener("keydown", (ev) => {
    const tag = (ev.target?.tagName || "").toLowerCase();
    const editing =
      tag === "input" || tag === "textarea" || tag === "select" || ev.target?.isContentEditable;
    if (!editing && !ev.ctrlKey && !ev.metaKey && !ev.altKey && ev.key === "?") {
      ev.preventDefault();
      if (shortcutsDialog?.open) closeShortcuts();
      else openShortcuts();
    }
  });

  // Keep topbar Live Health status dot synced with slot health transitions
  window.addEventListener("portico.event.v1.slot_health", () => {
    const dot = document.querySelector("#portico-health-pill .portico-status-dot");
    const txt = document.querySelector("#portico-health-pill .portico-health-pill-text");
    if (!dot || !txt) return;
    const unhealthy = document.querySelectorAll(
      '[data-slot-health="failed"], [data-slot-health="degraded"]',
    ).length;
    dot.classList.toggle("is-ok", unhealthy === 0);
    dot.classList.toggle("is-warn", unhealthy > 0);
    if (unhealthy > 0) {
      txt.textContent = `${unhealthy} slot${unhealthy === 1 ? "" : "s"} degraded`;
    }
  });

  // Cross-tab preference sync
  window.addEventListener("storage", (ev) => {
    if (ev.key !== PREFS_KEY || !ev.newValue) return;
    try {
      prefs = { ...defaultPrefs(), ...JSON.parse(ev.newValue), tenant: serverTenant };
      applyThemeAndDensity();
      applyRailState();
      renderPinsAndRecents();
    } catch {
      /* ignore */
    }
  });

  // Graceful Popover fallback if a legacy browser lacks `HTMLElement.prototype.popover`
  if (!Object.hasOwn(HTMLElement.prototype, "popover")) {
    document.querySelectorAll("[popovertarget]").forEach((btn) => {
      const targetId = btn.getAttribute("popovertarget");
      const pop = targetId ? document.getElementById(targetId) : null;
      if (!pop) return;
      pop.hidden = true;
      btn.addEventListener("click", () => {
        pop.hidden = !pop.hidden;
      });
    });
  }

  // Wire `/profile` page interactive forms (Saved Preferences + Saved Home Page Tabs)
  const profileRoot = document.querySelector('[data-screen="user-profile"]');
  if (profileRoot) {
    const profileForm = document.getElementById("portico-profile-prefs-form");
    const profileStatus = document.getElementById("portico-profile-save-status");
    const newTabForm = document.getElementById("portico-profile-new-tab-form");
    const tabsListEl = document.getElementById("portico-profile-tabs-list");
    const homeTabSelect = profileForm?.elements?.namedItem?.("default_home_tab");

    profileForm?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(profileForm);
      prefs.theme = String(fd.get("theme") || prefs.theme);
      prefs.density = String(fd.get("density") || prefs.density);
      prefs.locale = String(fd.get("locale") || prefs.locale);
      prefs.timezone = String(fd.get("timezone") || prefs.timezone);
      prefs.default_catalog_density = String(
        fd.get("default_catalog_density") || prefs.default_catalog_density,
      );
      prefs.default_marketplace_view = String(
        fd.get("default_marketplace_view") || prefs.default_marketplace_view,
      );
      prefs.default_home_tab = String(fd.get("default_home_tab") || "overview");
      prefs.sidebar_collapsed = Boolean(profileForm.elements.namedItem("sidebar_collapsed")?.checked);
      prefs.notify_mentions = Boolean(profileForm.elements.namedItem("notify_mentions")?.checked);
      prefs.notify_email_digest = Boolean(
        profileForm.elements.namedItem("notify_email_digest")?.checked,
      );

      applyThemeAndDensity();
      applyRailState();
      if (profileStatus) profileStatus.textContent = "Saving preferences…";
      const res = await savePrefs(true);
      if (res?.ok) {
        if (profileStatus) profileStatus.textContent = "Saved to your profile.";
        showToast("Profile preferences saved");
      } else {
        if (profileStatus) profileStatus.textContent = "Could not reach server; saved locally.";
        showToast("Saved locally (server unavailable)");
      }
    });

    newTabForm?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const input = document.getElementById("profile-new-tab-title");
      const title = input?.value?.trim() || "";
      if (!title) return;
      const qs = buildPrefsQuery();
      try {
        const res = await fetch(`/api/home/tabs${qs}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ title }),
        });
        const data = await res.json().catch(() => null);
        if (!res.ok || !data?.tab) {
          showToast(data?.error || "Could not create Home tab");
          return;
        }
        const tab = data.tab;
        const tabHref = `/home${qs ? `${qs}&` : "?"}tab=${encodeURIComponent(tab.id)}`;
        if (tabsListEl) {
          const emptyMsg = tabsListEl.querySelector(".text-muted:not(.mono)");
          if (emptyMsg && !tabsListEl.querySelector("[data-profile-saved-tab]")) {
            tabsListEl.replaceChildren();
          }
          const row = document.createElement("div");
          row.className = "w-row portico-profile-tab-row";
          row.dataset.profileSavedTab = tab.id;
          row.innerHTML = `<div class="w-stack" style="gap:2px;">
              <strong>${escapeHtml(tab.title)}</strong>
              <span class="text-muted mono" style="font-size:11.5px;">id: ${escapeHtml(tab.id)} · 0 portlets</span>
            </div>
            <div class="w-inline" style="gap:6px;">
              <a class="btn btn-sm" href="${escapeHtml(tabHref)}">Open Tab →</a>
              <button type="button" class="btn btn-sm" data-profile-delete-tab="${escapeHtml(tab.id)}" data-profile-delete-tab-title="${escapeHtml(tab.title)}">Delete</button>
            </div>`;
          tabsListEl.appendChild(row);
        }
        if (homeTabSelect && homeTabSelect.tagName === "SELECT") {
          const opt = document.createElement("option");
          opt.value = tab.id;
          opt.textContent = tab.title;
          homeTabSelect.appendChild(opt);
        }
        if (input) input.value = "";
        showToast(`Saved Home tab "${tab.title}"`);
      } catch {
        showToast("Network error creating Home tab");
      }
    });

    tabsListEl?.addEventListener("click", async (ev) => {
      const btn = ev.target?.closest?.("[data-profile-delete-tab]");
      if (!btn) return;
      const tabId = btn.getAttribute("data-profile-delete-tab");
      const tabTitle = btn.getAttribute("data-profile-delete-tab-title") || tabId;
      if (!tabId) return;
      const qs = buildPrefsQuery();
      try {
        const res = await fetch(`/api/home/tabs/${encodeURIComponent(tabId)}${qs}`, {
          method: "DELETE",
        });
        if (!res.ok) {
          showToast(`Could not delete tab "${tabTitle}"`);
          return;
        }
        btn.closest("[data-profile-saved-tab]")?.remove();
        if (homeTabSelect && homeTabSelect.tagName === "SELECT") {
          Array.from(homeTabSelect.options).forEach((o) => {
            if (o.value === tabId) o.remove();
          });
          if (prefs.default_home_tab === tabId) {
            prefs.default_home_tab = "overview";
            homeTabSelect.value = "overview";
            savePrefs(true);
          }
        }
        showToast(`Deleted Home tab "${tabTitle}"`);
      } catch {
        showToast("Network error deleting Home tab");
      }
    });
  }

  applyThemeAndDensity();
  applyRailState();
  renderPinsAndRecents();
  window.__porticoUserPrefs = { ...prefs };

  // Always hydrate authoritative server-side (PostgreSQL + Valkey) preferences for the active user
  const qs = buildPrefsQuery();
  fetch(`/api/user/preferences${qs}`, { cache: "no-store" })
    .then((r) => (r.ok ? r.json() : null))
    .then((d) => {
      if (!d?.preferences) return;
      const remote = d.preferences;
      const mergedRecents = Array.isArray(remote.recents) && remote.recents.length > 0
        ? remote.recents
        : prefs.recents;
      prefs = {
        ...defaultPrefs(),
        ...remote,
        recents: mergedRecents,
        tenant: serverTenant,
      };
      window.__porticoUserPrefs = { ...prefs };
      try {
        localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
      } catch {
        /* ignore */
      }
      applyThemeAndDensity();
      applyRailState();
      renderPinsAndRecents();
      syncProfileFormFromPrefs();
      window.dispatchEvent(new CustomEvent("portico.event.v1.prefs_hydrated", { detail: prefs }));
    })
    .catch(() => {
      /* ignore */
    });
}

/**
 * Wire offline mutation queue indicator (`#portico-offline-pill`) and Dev Harness enqueue/flush drills.
 */
export function wireOfflineSyncQueue(config = {}) {
  const pill = document.getElementById("portico-offline-pill");
  const principal = getActivePrincipal(config) || "default";
  const updatePill = (st) => {
    if (!pill) return;
    if (!st.online || st.pending > 0) {
      pill.hidden = false;
      pill.textContent = st.syncing
        ? `Syncing ${st.pending} queued…`
        : !st.online
          ? `Offline — ${st.pending} queued`
          : `${st.pending} queued · Replay`;
    } else {
      pill.hidden = true;
    }
  };
  const queue = initOfflineQueue({
    storageKey: `portico.offline_queue.v1.${principal}`,
    onChange: updatePill,
  });
  window.__porticoOfflineQueue = queue;
  updatePill(queue.status());

  pill?.addEventListener("click", async () => {
    const res = await queue.flush();
    showToast(`Replayed ${res.replayed} offline mutation(s), ${res.remaining} remaining`);
  });

  document.getElementById("dev-offline-enqueue")?.addEventListener("click", () => {
    queue.enqueue({
      url: config.telemetryEndpoint || "/api/telemetry/rum",
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        page: window.location.pathname,
        events: [{ kind: "interaction", widget_id: "offline-drill", duration_ms: 1 }],
      }),
      label: "Offline Drill Telemetry Sync",
    });
    showToast(`Queued offline mutation (${queue.size()} pending)`);
  });

  document.getElementById("dev-offline-flush")?.addEventListener("click", async () => {
    const res = await queue.flush();
    showToast(`Flushed offline queue: replayed=${res.replayed}, remaining=${res.remaining}`);
  });
}

/**
 * Wire Mobile Responsive Navigation Drawer (`<dialog id="portico-mobile-nav-dialog">`).
 */
export function wireMobileNavDialog() {
  const mobileNavBtn = document.getElementById("btn-mobile-nav");
  const mobileNavDialog = document.getElementById("portico-mobile-nav-dialog");
  const mobileNavClose = document.getElementById("btn-mobile-nav-close");
  mobileNavBtn?.addEventListener("click", () => {
    if (mobileNavDialog && !mobileNavDialog.open) mobileNavDialog.showModal();
  });
  mobileNavClose?.addEventListener("click", () => mobileNavDialog?.close());
  mobileNavDialog?.addEventListener("click", (ev) => {
    if (ev.target === mobileNavDialog) mobileNavDialog.close();
  });
}

/**
 * Wire Live Presence Heartbeats (20s server TTL, 12s client heartbeat, `#portico-presence-pill`).
 */
export function wirePresenceHeartbeat(config = {}) {
  const presencePill = document.getElementById("portico-presence-pill");
  if (!presencePill || document.documentElement.dataset.readOnly === "true") return;
  const principal = getActivePrincipal(config);
  const sessionKey = `portico.presence.sid.${principal || "anon"}`;
  let sid = "";
  try {
    sid = sessionStorage.getItem(sessionKey) || "";
    if (!sid) {
      sid = `tab-${Math.random().toString(36).slice(2, 10)}`;
      sessionStorage.setItem(sessionKey, sid);
    }
  } catch {
    sid = `tab-${Date.now()}`;
  }
  const screenPath = document.documentElement.dataset.activePath || window.location.pathname;
  const sendPresence = () => {
    if (document.visibilityState === "hidden") return;
    const qs = principal ? `?principal=${encodeURIComponent(principal)}` : "";
    fetch(`/api/presence/heartbeat${qs}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ screen: screenPath, session_id: sid }),
    })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (!d || !d.ok) return;
        const cnt = Number(d.active_count || 1);
        const names = Array.isArray(d.viewers)
          ? d.viewers.map((v) => v.display_name || v.principal).join(", ")
          : principal;
        presencePill.textContent = cnt === 1 ? "1 viewing" : `${cnt} viewing`;
        presencePill.title = `Active on ${screenPath}: ${names}`;
        presencePill.hidden = false;
      })
      .catch(() => {});
  };
  sendPresence();
  setInterval(sendPresence, PRESENCE_HEARTBEAT_INTERVAL_MS);
}

/**
 * Wire Idle / Session Expiry Warning Banner (`#portico-session-expiry-banner`) & renewal button.
 */
export function wireSessionExpiryBanner(config = {}) {
  const expiryBanner = document.getElementById("portico-session-expiry-banner");
  const expiryText = document.getElementById("portico-session-expiry-text");
  const renewBtn = document.getElementById("btn-session-renew");
  const principal = getActivePrincipal(config);
  let sessionExpiresAt = 0;

  window.addEventListener("portico:session-expires-at", (ev) => {
    const exp = Number(ev.detail?.expiresAt || 0);
    if (exp > 0) sessionExpiresAt = exp;
  });

  setInterval(() => {
    if (!expiryBanner || sessionExpiresAt <= 0) return;
    const remaining = sessionExpiresAt - Math.floor(Date.now() / 1000);
    if (remaining > 0 && remaining <= 120) {
      if (expiryText) {
        const uiDebug = document.documentElement?.dataset?.portalUiDebug === "true";
        expiryText.textContent = uiDebug
          ? `Session expires in ${remaining}s — renew your HttpOnly EdDSA session to keep working.`
          : `Session expires in ${remaining}s — renew your session to keep working.`;
      }
      expiryBanner.hidden = false;
    } else if (remaining > 120) {
      expiryBanner.hidden = true;
    }
  }, 5000);

  renewBtn?.addEventListener("click", async () => {
    try {
      const res = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ principal }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok) {
        sessionExpiresAt = Number(data.expires_at || 0);
        if (expiryBanner) expiryBanner.hidden = true;
        const uiDebug = document.documentElement?.dataset?.portalUiDebug === "true";
        showToast(uiDebug ? "Session renewed (HttpOnly EdDSA)" : "Session renewed");
      }
    } catch {
      /* ignore */
    }
  });
}
