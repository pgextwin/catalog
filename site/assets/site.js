(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.pgextwinSite = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const CALENDAR_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;
  const ENGLISH_MONTHS = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December"
  ];
  const DOWNLOADABLE_ROUTES = new Set(["implemented", "external-direct", "external-standalone"]);
  const EXTERNAL_ROUTES = new Set(["external-direct", "external-standalone"]);
  const UNAVAILABLE_ROUTES = new Set(["candidate", "license-excluded", "not-planned"]);

  function isValidCalendarDate(value) {
    if (typeof value !== "string") return false;
    const match = CALENDAR_DATE_PATTERN.exec(value);
    if (!match) return false;
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const date = new Date(Date.UTC(year, month - 1, day));
    return (
      date.getUTCFullYear() === year &&
      date.getUTCMonth() === month - 1 &&
      date.getUTCDate() === day
    );
  }

  function getUtcCalendarDate(date) {
    const target = date instanceof Date ? date : new Date();
    if (Number.isNaN(target.getTime())) return null;
    return target.toISOString().slice(0, 10);
  }

  function getLifecycleStatus(eolDate, effectiveDate) {
    if (!isValidCalendarDate(eolDate) || !isValidCalendarDate(effectiveDate)) {
      return "unknown";
    }
    return effectiveDate <= eolDate ? "maintained" : "historical";
  }

  function nextCalendarDate(value) {
    if (!isValidCalendarDate(value)) return null;
    const [year, month, day] = value.split("-").map(Number);
    const date = new Date(Date.UTC(year, month - 1, day + 1));
    return date.toISOString().slice(0, 10);
  }

  function formatCalendarDate(value, lang) {
    if (!isValidCalendarDate(value)) return value || "";
    const [year, month, day] = value.split("-").map(Number);
    if (lang === "ja") return `${year}年${month}月${day}日`;
    return `${ENGLISH_MONTHS[month - 1]} ${day}, ${year}`;
  }

  function filterExtensions(extensions, options) {
    const list = Array.isArray(extensions) ? extensions : [];
    const opts = options || {};
    const lang = opts.lang === "ja" ? "ja" : "en";
    const query = String(opts.query || "").trim().toLowerCase();
    const major = opts.major !== undefined && opts.major !== null && opts.major !== ""
      ? String(opts.major)
      : null;
    const tag = opts.tag ? String(opts.tag) : "";
    const req = opts.req ? String(opts.req) : "all";

    return list.filter((entry) => {
      if (major) {
        const majors = Array.isArray(entry.availableMajors) ? entry.availableMajors.map(String) : [];
        if (!majors.includes(major)) return false;
      }
      if (tag) {
        const tags = Array.isArray(entry.tags) ? entry.tags : [];
        if (!tags.includes(tag)) return false;
      }
      if (req === "no-preload" && entry.preload !== "none") return false;
      if (req === "no-archived" && entry.archived === true) return false;
      if (req === "hybrid" && entry.hasExternalOfficial !== true) return false;
      if (!query) return true;
      const haystack = (entry.searchText && (entry.searchText[lang] || entry.searchText.en)) || "";
      return haystack.toLowerCase().includes(query);
    });
  }

  function sortExtensions(extensions, sortKey) {
    const list = Array.isArray(extensions) ? [...extensions] : [];
    const key = sortKey || "name-asc";
    const cmpName = (a, b) =>
      String(a.displayName || a.name).localeCompare(String(b.displayName || b.name), "en", { sensitivity: "base" });

    if (key === "name-desc") {
      return list.sort((a, b) => -cmpName(a, b));
    }
    if (key === "upstream-release" || key === "upstream-commit" || key === "published") {
      const field =
        key === "upstream-release"
          ? "upstreamReleaseDate"
          : key === "upstream-commit"
            ? "upstreamCommitDate"
            : "publishedDate";
      return list.sort((a, b) => {
        const av = a[field] || "";
        const bv = b[field] || "";
        if (av && !bv) return -1;
        if (!av && bv) return 1;
        if (av !== bv) return bv.localeCompare(av);
        return cmpName(a, b);
      });
    }
    if (key === "size-asc" || key === "size-desc") {
      const field = key === "size-asc" ? "minSizeBytes" : "maxSizeBytes";
      const mult = key === "size-asc" ? 1 : -1;
      return list.sort((a, b) => {
        const av = typeof a[field] === "number" ? a[field] : null;
        const bv = typeof b[field] === "number" ? b[field] : null;
        if (av !== null && bv === null) return -1;
        if (av === null && bv !== null) return 1;
        if (av !== null && bv !== null && av !== bv) return (av - bv) * mult;
        return cmpName(a, b);
      });
    }
    return list.sort(cmpName);
  }

  function filterLandscape(entries, options) {
    const list = Array.isArray(entries) ? entries : [];
    const opts = options || {};
    const lang = opts.lang === "ja" ? "ja" : "en";
    const query = String(opts.query || "").trim().toLowerCase();
    const status = opts.status ? String(opts.status) : "";
    const sourceType = opts.sourceType ? String(opts.sourceType) : "";
    const quickGroup = opts.quickGroup ? String(opts.quickGroup) : "";

    return list.filter((entry) => {
      const distributions = Array.isArray(entry.distributions) ? entry.distributions : [];
      if (status && !distributions.includes(status)) return false;
      if (quickGroup === "downloadable" && !distributions.some((d) => DOWNLOADABLE_ROUTES.has(d))) {
        return false;
      }
      if (quickGroup === "external" && !distributions.some((d) => EXTERNAL_ROUTES.has(d))) {
        return false;
      }
      if (quickGroup === "unavailable" && !distributions.some((d) => UNAVAILABLE_ROUTES.has(d))) {
        return false;
      }
      if (sourceType) {
        const sourceTypes = Array.isArray(entry.sourceTypes) ? entry.sourceTypes : [];
        if (!sourceTypes.includes(sourceType)) return false;
      }
      if (!query) return true;
      const haystack = (entry.searchText && (entry.searchText[lang] || entry.searchText.en)) || "";
      return haystack.toLowerCase().includes(query);
    });
  }

  function findExternalCliMatches(landscapeEntries, query, lang) {
    const q = String(query || "").trim().toLowerCase();
    if (q.length < 2 || !Array.isArray(landscapeEntries)) return [];
    const lc = lang === "ja" ? "ja" : "en";
    return landscapeEntries.filter((entry) => {
      const dists = Array.isArray(entry.distributions) ? entry.distributions : [];
      const hasExternal = dists.some((d) => EXTERNAL_ROUTES.has(d));
      const isSelfBuilt = dists.includes("implemented");
      if (!hasExternal || isSelfBuilt) return false;
      const haystack = (entry.searchText && (entry.searchText[lc] || entry.searchText.en)) || "";
      return haystack.toLowerCase().includes(q);
    });
  }

  function record(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  function strings(value) {
    return Array.isArray(value) && value.every((item) => typeof item === "string");
  }

  function localizedText(value) {
    return record(value) && typeof value.en === "string" && typeof value.ja === "string";
  }

  function httpsUrl(value) {
    if (typeof value !== "string") return false;
    try {
      return new URL(value).protocol === "https:";
    } catch {
      return false;
    }
  }

  function extensionFilterEntry(row) {
    const dates = [row.publishedDate, row.upstreamCommitDate, row.upstreamReleaseDate];
    const sizes = [row.minSizeBytes, row.maxSizeBytes];
    return typeof row.displayName === "string" && localizedText(row.searchText)
      && Array.isArray(row.availableMajors) && row.availableMajors.every(Number.isSafeInteger)
      && strings(row.tags) && typeof row.preload === "string"
      && typeof row.archived === "boolean" && typeof row.hasExternalOfficial === "boolean"
      && dates.every((date) => date === null || typeof date === "string")
      && sizes.every((size) => size === null || (Number.isFinite(size) && size >= 0))
      && record(row.downloadsByMajor) && Object.values(row.downloadsByMajor).every(
        (item) => record(item) && httpsUrl(item.url) && (item.size === null || typeof item.size === "string")
      );
  }

  function landscapeFilterEntry(row) {
    return localizedText(row.displayName) && localizedText(row.searchText)
      && strings(row.distributions) && strings(row.sourceTypes);
  }

  function filterRoster(rows, entryLooksValid, elements, cards) {
    if (!Array.isArray(rows) || (!elements && rows.length === 0)) return false;
    if (elements && (rows.length !== elements.length || cards.size !== elements.length)) return false;
    const seen = new Set();
    for (const row of rows) {
      if (!record(row) || typeof row.name !== "string" || !row.name || seen.has(row.name)
          || (cards && !cards.has(row.name)) || !entryLooksValid(row)) return false;
      seen.add(row.name);
    }
    return true;
  }

  function buildLifecycleMessages(lang) {
    if (lang === "ja") {
      return {
        badge: {
          maintained: "サポート期間内",
          historical: "サポート終了／過去バージョン",
          unknown: "サポート期間不明"
        },
        detailMaintained: (major, eol) => `配布中のバイナリ · サポート終了日：${eol}`,
        detailHistorical: (major, eol) => `過去バージョンのバイナリ · PostgreSQL ${major}のサポート終了日：${eol}`,
        detailUnknown: "配布中のバイナリ · サポート情報が取得できません",
        noticeMaintained: (major, eol, nextDate) =>
          `PostgreSQL ${major}は${formatCalendarDate(eol, "ja")}まで保守対象です。サポート終了後も既存バイナリは保持しますが、${formatCalendarDate(nextDate, "ja")}以降の通常の新規ビルドではPG${major}を対象外とします。`,
        noticeHistorical: (major, eol, nextDate) =>
          `PostgreSQL ${major}は${formatCalendarDate(eol, "ja")}にサポートが終了しました（EOL）。既存バイナリは過去版のダウンロード用に保持しています。${formatCalendarDate(nextDate, "ja")}以降、通常の新規ビルドではPG${major}を対象外としています。`,
        noticeUnknown:
          "PostgreSQLのライフサイクル情報を取得できません。Catalogに登録された公開済みバイナリは引き続き表示しますが、現在の保守状況は判定できません。",
        catalogStatus: (count, date) => `${count}件の拡張機能を読み込みました（UTC ${date}時点）`,
        resultsCount: (shown, total) => `${total}件中${shown}件の拡張機能を表示しています。`,
        landscapeCount: (shown, total) => `対応状況${total}件中${shown}件を表示しています。`,
        copyButton: "SHA-256をコピー",
        copyCmd: "コピー",
        copied: "コピーしました",
        copiedToast: "クリップボードにコピーしました",
        copyUnavailable: "コピーできません",
        filtersLoading: "絞り込み情報を読み込み中です。",
        filtersUnavailable: "絞り込み情報を読み込めませんでした。現在は公開時点の一覧を絞り込まずに表示しています。詳細とダウンロードリンクは引き続き利用できます。",
        filtersRetry: "絞り込みを再読み込み",
        directDownloadPg: (major, size) => (size ? `PG ${major} ZIP (${size})` : `PG ${major} ZIP`)
      };
    }
    return {
      badge: {
        maintained: "Maintained",
        historical: "EOL / Historical",
        unknown: "Lifecycle unknown"
      },
      detailMaintained: (major, eol) => `Available binary · Supported through ${eol}`,
      detailHistorical: (major, eol) => `Historical binary · PostgreSQL ${major} reached EOL on ${eol}`,
      detailUnknown: "Available binary · Lifecycle data unavailable",
      noticeMaintained: (major, eol, nextDate) =>
        `PostgreSQL ${major} is supported through ${formatCalendarDate(eol, "en")}. Existing binaries will remain available after EOL, but new normal builds will exclude PG${major} beginning ${formatCalendarDate(nextDate, "en")}.`,
      noticeHistorical: (major, eol, nextDate) =>
        `PostgreSQL ${major} reached EOL on ${formatCalendarDate(eol, "en")}. Existing binaries remain available as historical downloads; normal new builds have excluded PG${major} since ${formatCalendarDate(nextDate, "en")}.`,
      noticeUnknown:
        "PostgreSQL lifecycle data is unavailable. Published binary availability is still shown from the catalog, but current maintenance status cannot be determined.",
      catalogStatus: (count, date) => `${count} extensions loaded (UTC ${date})`,
      resultsCount: (shown, total) => `${shown} of ${total} extensions shown.`,
      landscapeCount: (shown, total) => `${shown} of ${total} Landscape entries shown.`,
      copyButton: "Copy SHA-256",
      copyCmd: "Copy",
      copied: "Copied",
      copiedToast: "Copied to clipboard",
      copyUnavailable: "Copy unavailable",
      filtersLoading: "Loading filters.",
      filtersUnavailable: "Filters could not load. The published, unfiltered list is shown. Package details and download links are still available.",
      filtersRetry: "Retry filters",
      directDownloadPg: (major, size) => (size ? `PG ${major} ZIP (${size})` : `PG ${major} ZIP`)
    };
  }

  function initThemeToggle() {
    const btn = document.getElementById("theme-toggle");
    const rootEl = document.documentElement;
    let stored = null;
    try {
      stored = window.localStorage.getItem("pgextwin-theme");
    } catch {}
    if (stored === "dark" || stored === "light") {
      rootEl.dataset.theme = stored;
    }
    if (!btn) return;
    btn.hidden = false;
    btn.addEventListener("click", () => {
      const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      const current = rootEl.dataset.theme || (prefersDark ? "dark" : "light");
      const next = current === "dark" ? "light" : "dark";
      rootEl.dataset.theme = next;
      try {
        window.localStorage.setItem("pgextwin-theme", next);
      } catch {}
    });
  }

  function initDom() {
    if (typeof document === "undefined" || !document.getElementById) return;
    document.documentElement.classList.add("js-enhanced");
    initThemeToggle();

    const filtersUrl = document.documentElement.dataset.filtersUrl || "";

    const lang = document.documentElement.lang === "ja" ? "ja" : "en";
    const pageType = document.documentElement.dataset.page || "home";
    const msgs = buildLifecycleMessages(lang);
    const sharedUrlKeys = pageType === "home"
      ? ["q", "pg", "tag", "req", "sort", "extension"]
      : pageType === "cli" ? ["q", "status", "source", "group", "landscape"] : [];
    const languageLinks = sharedUrlKeys.length
      ? Array.from(document.querySelectorAll(".language-nav a[lang]"), (link) => [link, link.href])
      : [];

    const searchInput = document.getElementById("search");
    const clearSearchBtn = document.getElementById("clear-search");
    const pgFilter = document.getElementById("pg-filter");
    const pgPills = document.getElementById("pg-pills");
    const tagChips = document.getElementById("tag-chips");
    const sortSelect = document.getElementById("sort-select");
    const reqFilter = document.getElementById("req-filter");
    const viewToggle = document.getElementById("view-toggle");
    const resetFiltersBtn = document.getElementById("reset-filters");
    const externalBanner = document.getElementById("external-match-banner");
    const externalList = document.getElementById("external-match-list");
    const externalLink = document.getElementById("external-match-link");
    const extensionsGrid = document.getElementById("extensions");
    const statusElement = document.getElementById("status");
    const resultsCountElement = document.getElementById("results-count");
    const emptyStateElement = document.getElementById("empty-state");
    const lifecycleNoticeElement = document.getElementById("lifecycle-notice");

    const landscapeSearch = document.getElementById("landscape-search");
    const landscapeQuickPills = document.getElementById("landscape-quick-pills");
    const landscapeFilter = document.getElementById("landscape-filter");
    const landscapeSourceFilter = document.getElementById("landscape-source-filter");
    const landscapeResetBtn = document.getElementById("landscape-reset");
    const landscapeGrid = document.getElementById("landscape-grid");
    const landscapeCountElement = document.getElementById("landscape-count");
    const landscapeEmptyElement = document.getElementById("landscape-empty");

    const dialog = document.getElementById("detail-dialog");
    const dialogTitle = document.getElementById("detail-dialog-title");
    const dialogBadges = document.getElementById("detail-dialog-badges");
    const dialogTabs = document.getElementById("detail-dialog-tabs");
    const dialogBody = document.getElementById("detail-dialog-body");
    const dialogCloseBtn = document.getElementById("dialog-close");
    const dialogPrevBtn = document.getElementById("dialog-prev");
    const dialogNextBtn = document.getElementById("dialog-next");
    const copyToast = document.getElementById("copy-toast");

    const alternateLanguage = languageLinks.find(([link]) => !link.hasAttribute("aria-current"));
    if (dialogCloseBtn && alternateLanguage) {
      // A modal makes the header links inert; keep the locale switch reachable inside it.
      const [link, href] = alternateLanguage;
      const dialogLanguageLink = link.cloneNode(true);
      dialogLanguageLink.classList.add("btn-ghost");
      dialogCloseBtn.after(dialogLanguageLink);
      languageLinks.push([dialogLanguageLink, href]);
    }

    const extensionElements = extensionsGrid?.querySelectorAll("article[data-extension]");
    const landscapeElements = landscapeGrid?.querySelectorAll("article[data-landscape]");
    const extensionCards = new Map(Array.from(extensionElements || [], (card) => [card.dataset.extension, card]));
    const landscapeCards = new Map(Array.from(landscapeElements || [], (card) => [card.dataset.landscape, card]));

    let filtersData = null;
    let activeTag = "";
    let activeQuickStatus = "";
    let visibleExtensionOrder = [...extensionCards.keys()];
    let visibleLandscapeOrder = [...landscapeCards.keys()];
    let activeDialogState = null; // { kind: "extension"|"landscape", name, detailsEl, bodyEl }
    let toastTimer = null;

    function showToast(message) {
      if (!copyToast) return;
      copyToast.textContent = message;
      copyToast.hidden = false;
      if (toastTimer) window.clearTimeout(toastTimer);
      toastTimer = window.setTimeout(() => {
        copyToast.hidden = true;
      }, 2000);
    }

    async function copyToClipboard(text, button, defaultLabel) {
      try {
        if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
          throw new Error("Clipboard API unavailable");
        }
        await navigator.clipboard.writeText(text);
        if (button) button.textContent = msgs.copied;
        showToast(msgs.copiedToast);
      } catch (err) {
        console.warn(err);
        if (button) button.textContent = msgs.copyUnavailable;
      } finally {
        if (button) {
          window.setTimeout(() => {
            button.textContent = defaultLabel;
          }, 1600);
        }
      }
    }

    function returnActiveDialogContent() {
      if (!activeDialogState) return;
      const { detailsEl, bodyEl } = activeDialogState;
      if (detailsEl && bodyEl) {
        for (const panel of bodyEl.querySelectorAll(".detail-panel")) {
          panel.hidden = false;
          panel.removeAttribute("id");
          panel.removeAttribute("role");
          panel.removeAttribute("aria-labelledby");
          panel.removeAttribute("tabindex");
        }
        detailsEl.appendChild(bodyEl);
      }
      activeDialogState = null;
    }

    function setDialogTab(tabName) {
      if (!dialogTabs || !dialogBody) return;
      for (const btn of dialogTabs.querySelectorAll(".dialog-tab")) {
        const active = btn.dataset.tab === tabName;
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-selected", String(active));
        btn.tabIndex = active ? 0 : -1;
      }
      for (const panel of dialogBody.querySelectorAll(".detail-panel")) {
        panel.id = `dialog-panel-${panel.dataset.panel}`;
        panel.setAttribute("role", "tabpanel");
        panel.setAttribute("aria-labelledby", `dialog-tab-${panel.dataset.panel}`);
        panel.tabIndex = 0;
        panel.hidden = panel.dataset.panel !== tabName;
      }
    }

    function updateDialogNavButtons() {
      if (!dialogPrevBtn || !dialogNextBtn || !activeDialogState) return;
      const order = activeDialogState.kind === "extension" ? visibleExtensionOrder : visibleLandscapeOrder;
      const idx = order.indexOf(activeDialogState.name);
      dialogPrevBtn.disabled = idx <= 0;
      dialogNextBtn.disabled = idx < 0 || idx >= order.length - 1;
    }

    function syncLanguageLinks(url) {
      for (const [link, href] of languageLinks) {
        const localized = new URL(href);
        for (const key of sharedUrlKeys) {
          const value = url.searchParams.get(key);
          if (value) localized.searchParams.set(key, value);
        }
        localized.hash = url.hash;
        link.href = localized.href;
      }
    }

    function syncUrlParams(params, dialogKind) {
      try {
        const url = new URL(window.location.href);
        for (const [key, value] of Object.entries(params)) {
          if (value) url.searchParams.set(key, value);
          else url.searchParams.delete(key);
        }
        if (dialogKind && anchoredDialogName(url, dialogKind)) url.hash = "";
        if (url.href !== window.location.href) window.history.replaceState(null, "", url);
        syncLanguageLinks(url);
      } catch {}
    }

    function anchoredDialogName(url, kind) {
      const prefix = `#${kind}-`;
      if (!url.hash.startsWith(prefix)) return "";
      const name = url.hash.slice(prefix.length);
      const cards = kind === "extension" ? extensionCards : landscapeCards;
      return cards.has(name) ? name : "";
    }

    function syncDialogUrl(kind, name) {
      syncUrlParams({ [kind]: name }, kind);
    }

    function openDetailDialog(kind, name) {
      if (!dialog || !dialogBody) return;
      const card = kind === "extension" ? extensionCards.get(name) : landscapeCards.get(name);
      if (!card) return;
      const detailsEl = card.querySelector(kind === "extension" ? ".extension-collapse" : ".landscape-collapse");
      const bodyEl = detailsEl && detailsEl.querySelector(kind === "extension" ? ".extension-details-body" : ".landscape-detail-body");
      if (!detailsEl || !bodyEl) return;

      returnActiveDialogContent();
      activeDialogState = { kind, name, detailsEl, bodyEl };

      if (dialogTitle) {
        dialogTitle.textContent = bodyEl.dataset.dialogTitle || card.dataset.displayName || name;
      }
      if (dialogBadges) {
        dialogBadges.replaceChildren();
        if (kind === "extension") {
          const pgRange = card.dataset.pgRange;
          if (pgRange) {
            const pill = document.createElement("span");
            pill.className = "card-pg-range";
            pill.textContent = pgRange;
            dialogBadges.appendChild(pill);
          }
        } else {
          for (const badge of card.querySelectorAll(".landscape-status-label")) {
            dialogBadges.appendChild(badge.cloneNode(true));
          }
        }
      }

      // Sync selected PG major into CLI download command inside extension dialog
      if (kind === "extension") {
        const selectedMajor = pgFilter ? pgFilter.value : "";
        const extData = filtersData && filtersData.extensions.find((e) => e.name === name);
        const cmdMajor = selectedMajor || (extData && extData.availableMajors && extData.availableMajors[extData.availableMajors.length - 1]);
        if (cmdMajor) {
          const cmdText = `.\\pgextwin.exe download ${name} --source pgextwin --pg ${cmdMajor}`;
          const codeEl = bodyEl.querySelector(`[data-cli-cmd-ext="${name}"]`);
          const copyEl = bodyEl.querySelector(`[data-cli-copy-ext="${name}"]`);
          if (codeEl) codeEl.textContent = cmdText;
          if (copyEl) copyEl.dataset.copyText = cmdText;
        }
      }

      dialogBody.replaceChildren(bodyEl);
      dialogBody.scrollTop = 0;

      if (dialogTabs) {
        const hasPanels = bodyEl.querySelectorAll(".detail-panel").length > 0;
        dialogTabs.hidden = !hasPanels;
        if (hasPanels) setDialogTab("downloads");
      }

      updateDialogNavButtons();
      syncDialogUrl(kind, name);

      if (!dialog.open) {
        if (typeof dialog.showModal === "function") {
          dialog.showModal();
        } else {
          dialog.setAttribute("open", "");
        }
      }
    }

    function closeDetailDialog() {
      if (!dialog) return;
      if (activeDialogState) {
        syncDialogUrl(activeDialogState.kind, "");
      }
      returnActiveDialogContent();
      if (dialog.open) {
        if (typeof dialog.close === "function") dialog.close();
        else dialog.removeAttribute("open");
      }
    }

    function stepDialog(delta) {
      if (!activeDialogState) return;
      const order = activeDialogState.kind === "extension" ? visibleExtensionOrder : visibleLandscapeOrder;
      const idx = order.indexOf(activeDialogState.name);
      if (idx < 0) return;
      const nextName = order[idx + delta];
      if (nextName) openDetailDialog(activeDialogState.kind, nextName);
    }

    function updateLifecycleDom(effectiveDate, lifecycleMap) {
      if (!isValidCalendarDate(effectiveDate)) return;
      const roots = [extensionsGrid, dialogBody].filter(Boolean);
      for (const rootEl of roots) {
        for (const details of rootEl.querySelectorAll(".pg-version[data-pg]")) {
          const major = details.dataset.pg;
          const eol = (lifecycleMap && lifecycleMap[major]) || details.dataset.eol || "";
          const status = getLifecycleStatus(eol, effectiveDate);
          const badge = details.querySelector(".lifecycle-badge");
          if (badge) {
            badge.className = `lifecycle-badge lifecycle-badge--${status}`;
            badge.textContent = msgs.badge[status];
          }
          const detail = details.querySelector(".pg-version-detail");
          if (detail) {
            if (status === "maintained") detail.textContent = msgs.detailMaintained(major, eol);
            else if (status === "historical") detail.textContent = msgs.detailHistorical(major, eol);
            else detail.textContent = msgs.detailUnknown;
          }
        }
        for (const badge of rootEl.querySelectorAll(".lifecycle-badge[data-pg-badge]")) {
          const major = badge.dataset.pgBadge;
          const eol = (lifecycleMap && lifecycleMap[major]) || badge.dataset.eol || "";
          const status = getLifecycleStatus(eol, effectiveDate);
          badge.className = `lifecycle-badge lifecycle-badge--${status}`;
          badge.textContent = msgs.badge[status];
        }
      }
      if (lifecycleNoticeElement) {
        const pg14Eol = (lifecycleMap && lifecycleMap["14"]) || document.documentElement.dataset.pg14Eol || "";
        const status14 = getLifecycleStatus(pg14Eol, effectiveDate);
        const p = document.createElement("p");
        if (lang === "ja") p.lang = "ja";
        if (status14 === "maintained") {
          p.textContent = msgs.noticeMaintained(14, pg14Eol, nextCalendarDate(pg14Eol));
        } else if (status14 === "historical") {
          p.textContent = msgs.noticeHistorical(14, pg14Eol, nextCalendarDate(pg14Eol));
        } else {
          p.textContent = msgs.noticeUnknown;
        }
        lifecycleNoticeElement.replaceChildren(p);
      }
      if (statusElement && filtersData) {
        statusElement.textContent = msgs.catalogStatus(filtersData.extensions.length, effectiveDate);
      }
    }

    function syncPgUi(major) {
      if (pgFilter && pgFilter.value !== major) pgFilter.value = major;
      if (pgPills) {
        for (const btn of pgPills.querySelectorAll(".pill-btn[data-pg-value]")) {
          btn.classList.toggle("is-active", btn.dataset.pgValue === major);
        }
      }
    }

    function syncTagUi(tag) {
      activeTag = tag;
      if (tagChips) {
        for (const btn of tagChips.querySelectorAll(".tag-chip[data-tag]")) {
          const isActive = btn.dataset.tag === tag;
          btn.classList.toggle("is-active", isActive);
          btn.setAttribute("aria-pressed", isActive ? "true" : "false");
        }
      }
    }

    function syncLandscapeQuickUi(quick) {
      activeQuickStatus = quick;
      if (landscapeQuickPills) {
        for (const btn of landscapeQuickPills.querySelectorAll(".pill-btn[data-quick-status]")) {
          const selected = btn.dataset.quickStatus === quick;
          btn.classList.toggle("is-active", selected);
          btn.setAttribute("aria-pressed", String(selected));
        }
      }
    }

    function updateExternalSuggestions(query) {
      if (!externalBanner || !externalList || !filtersData) return;
      const matches = findExternalCliMatches(filtersData.landscape, query, lang);
      if (matches.length === 0) {
        externalBanner.hidden = true;
        externalList.replaceChildren();
        return;
      }
      const frag = document.createDocumentFragment();
      for (const item of matches.slice(0, 6)) {
        const li = document.createElement("li");
        const a = document.createElement("a");
        a.href = `./packages/${encodeURIComponent(item.name)}/`;
        a.textContent = (item.displayName && item.displayName[lang]) || item.name;
        li.appendChild(a);
        frag.appendChild(li);
      }
      externalList.replaceChildren(frag);
      if (externalLink) {
        externalLink.href = `./cli.html?q=${encodeURIComponent(query.trim())}#landscape-heading`;
      }
      externalBanner.hidden = false;
    }

    function applyExtensionFilters() {
      if (!filtersData || !extensionsGrid) return;
      const selectedMajor = pgFilter ? pgFilter.value : "";
      const query = searchInput ? searchInput.value : "";
      const sortKey = sortSelect ? sortSelect.value : "name-asc";
      const reqVal = reqFilter ? reqFilter.value : "all";

      if (clearSearchBtn) clearSearchBtn.hidden = !query;
      if (resetFiltersBtn) {
        resetFiltersBtn.hidden = !(query || selectedMajor || activeTag || reqVal !== "all" || sortKey !== "name-asc");
      }

      const filtered = filterExtensions(filtersData.extensions, {
        lang,
        query,
        major: selectedMajor,
        tag: activeTag,
        req: reqVal
      });
      const sorted = sortExtensions(filtered, sortKey);
      const matchedIds = new Set(sorted.map((e) => e.name));
      const extByName = new Map(filtersData.extensions.map((e) => [e.name, e]));
      visibleExtensionOrder = sorted.map((e) => e.name);

      // Reorder matched cards in DOM according to sort order
      const frag = document.createDocumentFragment();
      for (const entry of sorted) {
        const card = extensionCards.get(entry.name);
        if (card) frag.appendChild(card);
      }
      for (const [name, card] of extensionCards.entries()) {
        if (!matchedIds.has(name)) frag.appendChild(card);
      }
      extensionsGrid.appendChild(frag);

      for (const [name, card] of extensionCards.entries()) {
        const visible = matchedIds.has(name);
        card.hidden = !visible;
        if (!visible) continue;

        // Direct one-click ZIP download button when a PG major is selected
        const quickDlSlot = card.querySelector("[data-quick-dl]");
        if (quickDlSlot) {
          const entry = extByName.get(name);
          const dlInfo = selectedMajor && entry && entry.downloadsByMajor && entry.downloadsByMajor[selectedMajor];
          if (dlInfo && dlInfo.url) {
            const a = document.createElement("a");
            a.className = "quick-dl-btn";
            a.href = dlInfo.url;
            a.textContent = msgs.directDownloadPg(selectedMajor, dlInfo.size);
            quickDlSlot.replaceChildren(a);
          } else {
            quickDlSlot.replaceChildren();
          }
        }

        // Filter PG rows/items inside both card details and open dialog if this card is active
        const detailContainer = activeDialogState && activeDialogState.kind === "extension" && activeDialogState.name === name
          ? activeDialogState.bodyEl
          : card;

        for (const badge of detailContainer.querySelectorAll(".summary-pg[data-pg]")) {
          badge.hidden = Boolean(selectedMajor) && badge.dataset.pg !== selectedMajor;
        }
        for (const row of detailContainer.querySelectorAll(".binary-table tbody tr[data-pg]")) {
          row.hidden = Boolean(selectedMajor) && row.dataset.pg !== selectedMajor;
        }
        for (const li of detailContainer.querySelectorAll(".pg-list > li[data-pg]")) {
          li.hidden = Boolean(selectedMajor) && li.dataset.pg !== selectedMajor;
        }
        let shownScenarios = 0;
        for (const sc of detailContainer.querySelectorAll(".scenario-item[data-pg-majors]")) {
          const majorsAttr = sc.dataset.pgMajors;
          const applies = !selectedMajor || !majorsAttr || majorsAttr.split(",").includes(selectedMajor);
          sc.hidden = !applies;
          if (applies) shownScenarios += 1;
        }
        const emptyScenario = detailContainer.querySelector(".scenario-empty");
        if (emptyScenario) emptyScenario.hidden = shownScenarios !== 0;
      }

      if (resultsCountElement) {
        resultsCountElement.textContent = msgs.resultsCount(sorted.length, filtersData.extensions.length);
      }
      if (emptyStateElement) {
        emptyStateElement.hidden = sorted.length !== 0;
      }
      updateExternalSuggestions(query);

      if (pageType === "home") {
        syncUrlParams({
          q: query.trim(),
          pg: selectedMajor,
          tag: activeTag,
          req: reqVal !== "all" ? reqVal : "",
          sort: sortKey !== "name-asc" ? sortKey : ""
        });
      }
    }

    function applyLandscapeFilters() {
      if (!filtersData || !landscapeGrid) return;
      const query = landscapeSearch ? landscapeSearch.value : "";
      const status = landscapeFilter ? landscapeFilter.value : "";
      const sourceType = landscapeSourceFilter ? landscapeSourceFilter.value : "";

      if (landscapeResetBtn) {
        landscapeResetBtn.hidden = !(query || status || sourceType || activeQuickStatus);
      }

      const matched = filterLandscape(filtersData.landscape, {
        lang,
        query,
        status,
        sourceType,
        quickGroup: activeQuickStatus
      });
      const matchedIds = new Set(matched.map((e) => e.name));
      visibleLandscapeOrder = matched.map((e) => e.name);

      for (const [name, card] of landscapeCards.entries()) {
        card.hidden = !matchedIds.has(name);
      }
      if (landscapeCountElement) {
        landscapeCountElement.textContent = msgs.landscapeCount(matched.length, filtersData.landscape.length);
      }
      if (landscapeEmptyElement) {
        landscapeEmptyElement.hidden = matched.length !== 0;
      }
      if (pageType === "cli") {
        syncUrlParams({ q: query.trim(), status, source: sourceType, group: activeQuickStatus });
      }
    }

    function setViewMode(mode) {
      if (!extensionsGrid || !viewToggle) return;
      const isList = mode === "list";
      extensionsGrid.classList.toggle("extension-grid--list", isList);
      for (const btn of viewToggle.querySelectorAll(".view-btn[data-view]")) {
        const active = btn.dataset.view === (isList ? "list" : "grid");
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
      }
      try {
        window.localStorage.setItem("pgextwin-view", isList ? "list" : "grid");
      } catch {}
    }

    function wireInteractions() {
      // Restore saved view mode
      if (extensionsGrid && viewToggle) {
        let savedView = null;
        try {
          savedView = window.localStorage.getItem("pgextwin-view");
        } catch {}
        if (savedView === "list" || savedView === "grid") setViewMode(savedView);
        viewToggle.addEventListener("click", (event) => {
          const btn = event.target.closest(".view-btn[data-view]");
          if (btn) setViewMode(btn.dataset.view);
        });
      }

      // Global click delegation for copy buttons, card open buttons, tag picks, catalog jumps
      document.addEventListener("click", (event) => {
        const shaBtn = event.target.closest(".copy-button[data-sha256]");
        if (shaBtn) {
          event.stopPropagation();
          copyToClipboard(shaBtn.dataset.sha256 || "", shaBtn, msgs.copyButton);
          return;
        }
        const cmdBtn = event.target.closest(".copy-cmd-btn[data-copy-text]");
        if (cmdBtn) {
          event.stopPropagation();
          const defaultLabel = cmdBtn.dataset.defaultLabel || cmdBtn.textContent;
          cmdBtn.dataset.defaultLabel = defaultLabel;
          copyToClipboard(cmdBtn.dataset.copyText || "", cmdBtn, defaultLabel);
          return;
        }
        const tagPick = event.target.closest("[data-tag-pick]");
        if (tagPick && filtersData) {
          event.stopPropagation();
          const picked = tagPick.dataset.tagPick || "";
          syncTagUi(activeTag === picked ? "" : picked);
          applyExtensionFilters();
          return;
        }
        const openExtBtn = event.target.closest("[data-open-extension]");
        if (openExtBtn) {
          openDetailDialog("extension", openExtBtn.dataset.openExtension);
          return;
        }
        const openLandBtn = event.target.closest("[data-open-landscape]");
        if (openLandBtn) {
          openDetailDialog("landscape", openLandBtn.dataset.openLandscape);
          return;
        }
        const catJump = event.target.closest("a[data-catalog-target]");
        if (catJump && extensionsGrid) {
          event.preventDefault();
          const targetName = catJump.dataset.catalogTarget;
          if (targetName) openDetailDialog("extension", targetName);
          return;
        }
        // Allow clicking anywhere on a card face (excluding links/buttons) to open details
        const cardFace = event.target.closest(".card-face");
        if (cardFace && !event.target.closest("a, button, input, select")) {
          const extCard = cardFace.closest("article[data-extension]");
          if (extCard) {
            openDetailDialog("extension", extCard.dataset.extension);
            return;
          }
          const landCard = cardFace.closest("article[data-landscape]");
          if (landCard) {
            openDetailDialog("landscape", landCard.dataset.landscape);
          }
        }
      });

      // Dialog controls
      if (dialog) {
        if (dialogCloseBtn) dialogCloseBtn.addEventListener("click", closeDetailDialog);
        if (dialogPrevBtn) dialogPrevBtn.addEventListener("click", () => stepDialog(-1));
        if (dialogNextBtn) dialogNextBtn.addEventListener("click", () => stepDialog(1));
        if (dialogTabs) {
          dialogTabs.addEventListener("click", (event) => {
            const tabBtn = event.target.closest(".dialog-tab[data-tab]");
            if (tabBtn) setDialogTab(tabBtn.dataset.tab);
          });
          dialogTabs.addEventListener("keydown", (event) => {
            if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
            const tabs = Array.from(dialogTabs.querySelectorAll(".dialog-tab"));
            const index = tabs.indexOf(event.target);
            if (index < 0) return;
            let next;
            switch (event.key) {
              case "ArrowLeft": next = (index - 1 + tabs.length) % tabs.length; break;
              case "ArrowRight": next = (index + 1) % tabs.length; break;
              case "Home": next = 0; break;
              case "End": next = tabs.length - 1; break;
              default: return;
            }
            event.preventDefault();
            setDialogTab(tabs[next].dataset.tab);
            tabs[next].focus();
          });
        }
        dialog.addEventListener("click", (event) => {
          if (event.target === dialog) closeDetailDialog();
        });
        dialog.addEventListener("close", () => {
          if (activeDialogState) {
            syncDialogUrl(activeDialogState.kind, "");
            returnActiveDialogContent();
          }
        });
      }

      // Keyboard shortcuts: "/" focuses search, ArrowLeft/Right steps dialog
      document.addEventListener("keydown", (event) => {
        if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
        const tagName = (event.target && event.target.tagName) || "";
        const inInput = tagName === "INPUT" || tagName === "TEXTAREA" || tagName === "SELECT";
        if (event.key === "/" && !inInput) {
          const targetSearch = searchInput || landscapeSearch;
          if (targetSearch && !targetSearch.disabled && (!dialog || !dialog.open)) {
            event.preventDefault();
            targetSearch.focus();
            targetSearch.select();
          }
        } else if (dialog && dialog.open && !inInput && !event.shiftKey) {
          if (event.key === "ArrowLeft") stepDialog(-1);
          else if (event.key === "ArrowRight") stepDialog(1);
        }
      });

      // Home filters
      if (searchInput) searchInput.addEventListener("input", applyExtensionFilters);
      if (clearSearchBtn && searchInput) {
        clearSearchBtn.addEventListener("click", () => {
          searchInput.value = "";
          applyExtensionFilters();
          searchInput.focus();
        });
      }
      if (pgFilter) {
        pgFilter.addEventListener("change", () => {
          syncPgUi(pgFilter.value);
          applyExtensionFilters();
        });
      }
      if (pgPills) {
        pgPills.addEventListener("click", (event) => {
          const btn = event.target.closest(".pill-btn[data-pg-value]");
          if (!btn) return;
          syncPgUi(btn.dataset.pgValue);
          applyExtensionFilters();
        });
      }
      if (tagChips) {
        tagChips.addEventListener("click", (event) => {
          const btn = event.target.closest(".tag-chip[data-tag]");
          if (!btn) return;
          const next = btn.dataset.tag;
          syncTagUi(next && activeTag === next ? "" : next);
          applyExtensionFilters();
        });
      }
      if (sortSelect) sortSelect.addEventListener("change", applyExtensionFilters);
      if (reqFilter) reqFilter.addEventListener("change", applyExtensionFilters);
      if (resetFiltersBtn) {
        resetFiltersBtn.addEventListener("click", () => {
          if (searchInput) searchInput.value = "";
          syncPgUi("");
          syncTagUi("");
          if (sortSelect) sortSelect.value = "name-asc";
          if (reqFilter) reqFilter.value = "all";
          applyExtensionFilters();
        });
      }

      // CLI landscape filters
      if (landscapeSearch) landscapeSearch.addEventListener("input", applyLandscapeFilters);
      if (landscapeFilter) {
        landscapeFilter.addEventListener("change", () => {
          if (landscapeFilter.value) syncLandscapeQuickUi("");
          applyLandscapeFilters();
        });
      }
      if (landscapeSourceFilter) landscapeSourceFilter.addEventListener("change", applyLandscapeFilters);
      if (landscapeQuickPills) {
        landscapeQuickPills.addEventListener("click", (event) => {
          const btn = event.target.closest(".pill-btn[data-quick-status]");
          if (!btn) return;
          if (landscapeFilter) landscapeFilter.value = "";
          syncLandscapeQuickUi(btn.dataset.quickStatus);
          applyLandscapeFilters();
        });
      }
      if (landscapeResetBtn) {
        landscapeResetBtn.addEventListener("click", () => {
          if (landscapeSearch) landscapeSearch.value = "";
          if (landscapeFilter) landscapeFilter.value = "";
          if (landscapeSourceFilter) landscapeSourceFilter.value = "";
          syncLandscapeQuickUi("");
          applyLandscapeFilters();
        });
      }

      // Restore initial URL state
      const currentUrl = new URL(window.location.href);
      const qParam = currentUrl.searchParams.get("q");
      if (pageType === "home") {
        if (qParam && searchInput) searchInput.value = qParam;
        const pgParam = currentUrl.searchParams.get("pg");
        if (pgParam) syncPgUi(pgParam);
        const tagParam = currentUrl.searchParams.get("tag");
        if (tagParam) syncTagUi(tagParam);
        const reqParam = currentUrl.searchParams.get("req");
        if (reqParam && reqFilter) reqFilter.value = reqParam;
        const sortParam = currentUrl.searchParams.get("sort");
        if (sortParam && sortSelect) sortSelect.value = sortParam;
      } else if (pageType === "cli") {
        if (qParam && landscapeSearch) landscapeSearch.value = qParam;
        for (const [key, select] of [["status", landscapeFilter], ["source", landscapeSourceFilter]]) {
          const value = currentUrl.searchParams.get(key);
          if (value && select && Array.from(select.options).some((option) => option.value === value)) {
            select.value = value;
          }
        }
        // As with the controls, a detailed status and a quick group are mutually exclusive.
        const group = currentUrl.searchParams.get("group");
        const buttons = landscapeQuickPills?.querySelectorAll("[data-quick-status]") || [];
        const hasGroup = group && Array.from(buttons).some((btn) => btn.dataset.quickStatus === group);
        syncLandscapeQuickUi(!landscapeFilter?.value && hasGroup ? group : "");
      }
    }

    wireInteractions();
    if (languageLinks.length) {
      const update = () => syncLanguageLinks(new URL(window.location.href));
      window.addEventListener("hashchange", update);
      update();
    }

    // The published cards and their details do not depend on the filter index.
    const currentUrl = new URL(window.location.href);
    for (const [kind, cards] of [["extension", extensionCards], ["landscape", landscapeCards]]) {
      const param = currentUrl.searchParams.get(kind);
      const name = cards.has(param) ? param : anchoredDialogName(currentUrl, kind);
      if (name && cards.has(name)) openDetailDialog(kind, name);
    }

    if (!filtersUrl) return;
    const feedback = document.getElementById("filter-feedback");
    const message = document.getElementById("filter-feedback-message");
    const retry = document.getElementById("filter-retry");
    const controls = [
      searchInput, clearSearchBtn, pgFilter, sortSelect, reqFilter, resetFiltersBtn,
      landscapeSearch, landscapeFilter, landscapeSourceFilter, landscapeResetBtn,
      ...document.querySelectorAll("#pg-pills button, #tag-chips button, [data-tag-pick], #landscape-quick-pills button")
    ].filter(Boolean);
    const initialDisabled = new Map(controls.map((control) => [control, control.disabled]));

    function setFiltersReady(ready) {
      for (const [control, disabled] of initialDisabled) control.disabled = !ready || disabled;
    }

    async function loadFilters(retrying = false) {
      const restoreFocus = retrying && document.activeElement === retry;
      setFiltersReady(false);
      if (feedback) feedback.hidden = false;
      if (message) message.textContent = msgs.filtersLoading;
      if (retry) {
        retry.hidden = !retrying;
        retry.disabled = true;
      }
      const controller = new AbortController();
      const timer = window.setTimeout(() => controller.abort(), 10000);
      try {
        const response = await fetch(filtersUrl, {
          signal: controller.signal,
          ...(retrying ? { cache: "reload" } : {})
        });
        if (!response.ok) throw new Error(`Filter index HTTP ${response.status}`);
        const payload = await response.json();
        // Validate the index and the static page as a pair before mutating either view.
        if (payload?.schemaVersion !== 1
            || !filterRoster(payload.extensions, extensionFilterEntry, extensionElements,
              extensionElements ? extensionCards : null)
            || !filterRoster(payload.landscape, landscapeFilterEntry, landscapeElements,
              landscapeElements ? landscapeCards : null)
            || !record(payload.postgresqlLifecycle)
            || !Object.values(payload.postgresqlLifecycle).every(isValidCalendarDate)) {
          throw new Error("Filter index does not match the published page");
        }
        filtersData = payload;
        const effectiveDate = getUtcCalendarDate(new Date());
        if (effectiveDate) {
          updateLifecycleDom(effectiveDate, payload.postgresqlLifecycle || {});
        }
        applyExtensionFilters();
        applyLandscapeFilters();
        updateDialogNavButtons();
        setFiltersReady(true);
        if (restoreFocus && (document.activeElement === retry || document.activeElement === document.body)) {
          (searchInput || landscapeSearch)?.focus();
        }
        if (feedback) feedback.hidden = true;
      } catch (error) {
        filtersData = null;
        if (message) message.textContent = msgs.filtersUnavailable;
        if (retry) {
          retry.disabled = false;
          retry.hidden = false;
          if (restoreFocus && document.activeElement === document.body) retry.focus();
        }
        console.warn("Filter payload unavailable; static HTML remains readable:", error);
      } finally {
        window.clearTimeout(timer);
      }
    }

    if (retry) {
      retry.textContent = msgs.filtersRetry;
      retry.addEventListener("click", () => loadFilters(true));
    }
    loadFilters();
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initDom);
    } else {
      initDom();
    }
  }

  return {
    formatCalendarDate,
    getLifecycleStatus,
    getUtcCalendarDate,
    isValidCalendarDate,
    nextCalendarDate,
    filterExtensions,
    sortExtensions,
    filterLandscape,
    findExternalCliMatches
  };
});
