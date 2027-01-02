(() => {
  "use strict";

  const state = {
    initialized: false, locked: true, loading: false, pendingReset: false,
    hasMore: false, offset: 0, total: 0, icons: new Map(), revealTimers: new Map(),
    orderItems: [], selectedOrderIndex: -1, sections: [], activeSectionId: null,
    sectionIcon: "folder", trayOrderItems: [], draggingEntryId: null, draggingTrayIndex: -1,
    vaultPath: "", newVaultDirectory: "", singularityPath: "", importColumns: [],
    pendingTrayCopy: null,
  };
  let confirmResolver = null;
  const byId = (id) => document.getElementById(id);
  const grid = byId("entry-grid");
  const mainScroll = byId("main-scroll");
  const scrollTopButton = byId("scroll-to-top-button");
  const searchInput = byId("search-input");
  const sortSelect = byId("sort-select");
  const entryDialog = byId("entry-dialog");
  const entryForm = byId("entry-form");
  const brandAssets = byId("brand-assets");
  let searchTimer = null;
  const iconPaths = {
    key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8 2 2-2 2 2 2-3 3-2-2-3 3"/>',
    copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/>',
    eye: '<path d="M2.5 12s3.3-6 9.5-6 9.5 6 9.5 6-3.3 6-9.5 6-9.5-6-9.5-6Z"/><circle cx="12" cy="12" r="2.5"/>',
    eyeOff: '<path d="m3 3 18 18M10.6 6.2A10.7 10.7 0 0 1 12 6c6.2 0 9.5 6 9.5 6a15.8 15.8 0 0 1-3.1 3.6M6.2 6.3C3.8 7.8 2.5 12 2.5 12s3.3 6 9.5 6c1.2 0 2.3-.3 3.2-.7"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
    pin: '<path d="m16 3 5 5-4 1-4 4-1 7-2-2-2-2-2-2-2-2 7-1 4-4z"/><path d="m7 17-4 4"/>',
    notes: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h8"/>',
    edit: '<path d="M12 20h9"/><path d="m16.5 3.5 4 4L8 20l-5 1 1-5z"/>',
    trash: '<path d="M3 6h18M8 6V4h8v2m3 0-1 15H6L5 6m4 4v7m6-7v7"/>',
    folder: '<path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M3 10h18"/>',
    briefcase: '<rect x="3" y="7" width="18" height="14" rx="2"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2m-13 5h18m-11 0v2h4v-2"/>',
    heart: '<path d="M20.8 8.6c0 5.2-8.8 11-8.8 11S3.2 13.8 3.2 8.6A4.6 4.6 0 0 1 12 6.3a4.6 4.6 0 0 1 8.8 2.3Z"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18m0-18a15 15 0 0 0 0 18"/>',
    code: '<path d="m8 8-4 4 4 4m8-8 4 4-4 4m-3-11-2 14"/>',
    gamepad: '<path d="M6 9h12a4 4 0 0 1 3.8 5l-1 3a2 2 0 0 1-3.3 1l-2.2-2H8.7l-2.2 2a2 2 0 0 1-3.3-1l-1-3A4 4 0 0 1 6 9Z"/><path d="M7 12v4m-2-2h4m7-1h.01M18 15h.01"/>',
    home: '<path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-6v-7h-4v7H4a1 1 0 0 1-1-1z"/>',
    star: '<path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1.1 6.2L12 17.3l-5.6 2.9 1.1-6.2L3 9.6l6.2-.9z"/>',
    mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
    shopping: '<path d="M5 8h14l1 13H4L5 8Zm3 0a4 4 0 0 1 8 0"/>',
    bank: '<path d="m3 9 9-6 9 6M4 10h16M6 10v9m4-9v9m4-9v9m4-9v9M3 21h18"/>',
    grid: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>',
    grip: '<circle cx="9" cy="5" r="1"/><circle cx="15" cy="5" r="1"/><circle cx="9" cy="12" r="1"/><circle cx="15" cy="12" r="1"/><circle cx="9" cy="19" r="1"/><circle cx="15" cy="19" r="1"/>',
  };
  const sectionIconNames = ["folder", "briefcase", "heart", "globe", "code", "gamepad", "home", "star", "mail", "shopping", "bank", "grid"];

  function svgIcon(name, className = "ui-icon") {
    const icon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    icon.setAttribute("class", className);
    icon.setAttribute("viewBox", "0 0 24 24");
    icon.setAttribute("aria-hidden", "true");
    icon.innerHTML = iconPaths[name] || iconPaths.key;
    return icon;
  }

  async function apiCall(name, ...args) {
    if (!window.pywebview || !window.pywebview.api || typeof window.pywebview.api[name] !== "function") {
      throw new Error("The local vault bridge is not ready. Close and reopen Black Hole.");
    }
    return window.pywebview.api[name](...args);
  }

  function toast(message, error = false) {
    const node = document.createElement("div");
    node.className = `toast${error ? " error" : ""}`;
    node.textContent = message;
    byId("toast-region").append(node);
    window.setTimeout(() => node.remove(), 2600);
  }

  function setTheme(theme) {
    const resolved = theme === "system"
      ? (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
      : theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = resolved;
    const logo = resolved === "light" ? brandAssets.dataset.light : brandAssets.dataset.dark;
    document.querySelectorAll("[data-brand-logo]").forEach((image) => { image.src = logo; });
    document.querySelectorAll("[data-brand-mark]").forEach((image) => { image.src = brandAssets.dataset.mark; });
  }
  setTheme(document.documentElement.dataset.theme);

  function setLocked(locked) {
    state.locked = locked;
    if (locked) byId("legacy-encryption-warning").classList.add("is-hidden");
    byId("window-titlebar").classList.toggle("is-locked", locked);
    byId("lock-screen").classList.toggle("is-hidden", !locked);
    byId("app-shell").classList.toggle("is-hidden", locked);
    if (locked) window.setTimeout(() => {
      const field = byId("unlock-form").classList.contains("is-hidden")
        ? byId("setup-form").classList.contains("is-hidden") ? byId("import-sync-key") : byId("setup-password")
        : byId("master-password");
      field.focus();
    }, 100);
  }

  function showSetupScreen() {
    setLocked(true);
    byId("lock-eyebrow").textContent = "FIRST TIME SETUP";
    byId("lock-title").textContent = "Create your vault";
    byId("lock-copy").textContent = "Choose a strong master password to protect your entries.";
    byId("unlock-form").classList.add("is-hidden");
    byId("setup-form").classList.remove("is-hidden");
    byId("import-vault-form").classList.add("is-hidden");
  }

  function showVaultImportForm() {
    byId("setup-form").classList.add("is-hidden");
    byId("import-vault-form").classList.remove("is-hidden");
    byId("lock-title").textContent = "Import an existing vault";
    byId("lock-copy").textContent = "Choose the database and enter its sync key and master password.";
    window.setTimeout(() => byId("import-sync-key").focus(), 80);
  }

  async function enterVault() {
    byId("master-password").value = "";
    byId("setup-password").value = "";
    byId("setup-confirm").value = "";
    byId("import-master-password").value = "";
    try { setWindowMaximized(await apiCall("maximizeWindow")); } catch (_) {}
    setLocked(false);
    await refreshSections();
    await refreshEntries(true);
  }

  function requestTrayUnlock(entryId) {
    const selectedId = Number(entryId);
    state.pendingTrayCopy = selectedId;
    byId("lock-brand-logo").classList.add("is-hidden");
    const selectedIcon = byId("lock-entry-icon");
    selectedIcon.classList.remove("is-hidden", "has-image");
    selectedIcon.replaceChildren(svgIcon("key", "lock-entry-fallback"));
    apiCall("getPinnedIcon", selectedId).then((data) => {
      if (state.pendingTrayCopy === selectedId && data) applyIcon(selectedIcon, data);
    }).catch(() => {});
    byId("lock-eyebrow").textContent = "VERIFY TO COPY";
    byId("lock-title").textContent = "Confirm your identity";
    byId("lock-copy").textContent = "Enter your master password to copy this pinned password.";
    byId("unlock-form").classList.remove("is-hidden");
    byId("setup-form").classList.add("is-hidden");
    byId("import-vault-form").classList.add("is-hidden");
    byId("unlock-error").textContent = "";
    setLocked(true);
  }

  function lockVault() {
    for (const timer of state.revealTimers.values()) window.clearTimeout(timer);
    state.revealTimers.clear();
    state.icons.clear();
    state.offset = 0;
    state.total = 0;
    state.hasMore = false;
    state.loading = false;
    state.pendingReset = false;
    state.orderItems = [];
    state.selectedOrderIndex = -1;
    state.sections = [];
    state.activeSectionId = null;
    state.trayOrderItems = [];
    state.pendingTrayCopy = null;
    byId("lock-brand-logo").classList.remove("is-hidden");
    byId("lock-entry-icon").classList.add("is-hidden");
    byId("lock-entry-icon").classList.remove("has-image");
    byId("lock-entry-icon").replaceChildren(svgIcon("key", "lock-entry-fallback"));
    if (confirmResolver) confirmResolver(false);
    confirmResolver = null;
    grid.replaceChildren();
    byId("entry-count").textContent = "0";
    byId("custom-sections").replaceChildren();
    byId("all-entries-button").classList.add("active");
    byId("all-entries-button").setAttribute("aria-current", "page");
    byId("collection-title").textContent = "All entries";
    searchInput.value = "";
    byId("order-list").replaceChildren();
    byId("notes-title").textContent = "";
    byId("notes-body").textContent = "";
    byId("more-menu").classList.add("is-hidden");
    byId("more-button").setAttribute("aria-expanded", "false");
    hideEmptyState();
    entryForm.reset();
    entryForm.dataset.entryId = "";
    byId("icon-file-input").value = "";
    byId("master-password").value = "";
    if (entryDialog.open) entryDialog.close();
    const notesDialog = byId("notes-dialog");
    if (notesDialog.open) notesDialog.close();
    const orderDialog = byId("order-dialog");
    if (orderDialog.open) orderDialog.close();
    for (const id of ["settings-dialog", "sync-key-dialog", "change-password-dialog", "reset-dialog",
      "about-dialog", "import-dialog", "column-map-dialog", "export-dialog", "singularity-dialog",
      "section-dialog", "tray-order-dialog", "confirm-dialog"]) {
      const dialog = byId(id);
      if (dialog.open) dialog.close();
    }
    byId("sync-key-form").reset();
    byId("sync-key-value").value = "";
    byId("sync-key-result").classList.add("is-hidden");
    byId("reveal-sync-key").classList.remove("is-hidden");
    byId("change-password-form").reset();
    byId("reset-form").reset();
    byId("export-form").reset();
    byId("singularity-form").reset();
    setLocked(true);
  }

  async function initialize() {
    if (state.initialized) return;
    state.initialized = true;
    try {
      const status = await apiCall("getStatus");
      setTheme(status.theme);
      setWindowMaximized(false);
      byId("version-label").textContent = `v${status.version || ""}`;
      if (["default", "a-z", "z-a", "custom"].includes(status.orderMode)) sortSelect.value = status.orderMode;
      byId("edit-order-button").classList.toggle("is-hidden", sortSelect.value !== "custom");
      if (status.needsSetup) showSetupScreen();
      else {
        byId("lock-eyebrow").textContent = "PRIVATE PASSWORD VAULT";
        byId("lock-title").textContent = "Welcome back";
        byId("lock-copy").textContent = "Unlock your vault to continue.";
        byId("unlock-form").classList.remove("is-hidden");
        byId("setup-form").classList.add("is-hidden");
        byId("import-vault-form").classList.add("is-hidden");
        setLocked(status.locked);
        if (!status.locked) setWindowMaximized(await apiCall("maximizeWindow"));
        if (!status.locked) {
          await refreshSections();
          await refreshEntries(true);
        }
        apiCall("getSettings").then((settings) => {
          if (settings.checkUpdates) checkForUpdates(false);
        }).catch(() => {});
      }
    } catch (error) {
      state.initialized = false;
      toast(error.message || "Could not open the vault.", true);
    }
  }

  function hideEmptyState() {
    byId("empty-state").classList.add("is-hidden");
    byId("loading-state").classList.add("is-hidden");
  }

  function updateScrollTopButton() {
    scrollTopButton.classList.toggle("is-hidden", mainScroll.scrollTop < mainScroll.clientHeight);
  }

  async function refreshEntries(reset = false) {
    if (state.loading) {
      if (reset && !state.locked) state.pendingReset = true;
      return;
    }
    if (reset) {
      state.offset = 0;
      state.hasMore = true;
      state.icons.clear();
      grid.replaceChildren();
    }
    if (!state.hasMore) return;
    state.loading = true;
    byId("loading-state").classList.remove("is-hidden");
    hideEmptyState();
    try {
      if (reset && sortSelect.value === "custom") {
        const order = await apiCall("getCustomOrder", state.activeSectionId);
        if (!order.ok) throw new Error(order.error || "Could not load the custom order.");
        state.orderItems = order.entries || [];
      }
      const result = await apiCall(
        "getEntries", searchInput.value.trim(), sortSelect.value, state.offset, state.activeSectionId,
      );
      if (result.error) throw new Error(result.error);
      if (state.locked && !result.locked) return;
      if (result.locked) {
        setLocked(true);
        return;
      }
      applyEncryptionWarning(result.encryptionVersion, result.encryptionCleanupPending);
      state.total = result.total;
      state.offset = result.nextOffset;
      state.hasMore = result.hasMore;
      if (reset && result.total === 0) {
        const activeSection = state.sections.find((section) => section.id === state.activeSectionId);
        byId("empty-title").textContent = searchInput.value.trim()
          ? "No matching entries"
          : activeSection ? `No cards in ${activeSection.name}` : "Your vault is empty";
        byId("empty-copy").textContent = searchInput.value.trim()
          ? "Try another name or clear your search."
          : activeSection ? "Add a password card here or assign existing cards to this list." : "Add your first login and keep it close at hand.";
        byId("empty-add-button").classList.toggle("is-hidden", Boolean(searchInput.value.trim()));
        byId("empty-state").classList.remove("is-hidden");
      } else {
        renderEntries(result.entries);
      }
    } catch (error) {
      toast(error.message || "Could not load entries.", true);
    } finally {
      state.loading = false;
      byId("loading-state").classList.add("is-hidden");
      if (state.pendingReset && !state.locked) {
        state.pendingReset = false;
        refreshEntries(true);
      }
    }
  }

  function applyEncryptionWarning(version, cleanupPending = false) {
    const warning = byId("legacy-encryption-warning");
    const isLegacy = Number(version) < 2;
    const isVisible = isLegacy || Boolean(cleanupPending);
    warning.classList.toggle("is-hidden", !isVisible);
    warning.querySelector("span").textContent = isLegacy
      ? "Older format: usernames and notes are unencrypted"
      : "Encrypted; storage cleanup pending";
    warning.querySelector("button").textContent = isLegacy ? "Review" : "Details";
    warning.title = isLegacy
      ? "Passwords are encrypted. Usernames and notes are readable in this older database format."
      : cleanupPending
        ? "Encryption is active. Black Hole will retry removing old plaintext from the database when it starts."
        : "Usernames, notes, and passwords are encrypted.";
  }

  function makeButton(label, className, handler, title = label) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = className;
    button.textContent = label;
    button.title = title;
    button.addEventListener("click", handler);
    return button;
  }

  function renderEntries(entries) {
    const fragment = document.createDocumentFragment();
    for (const entry of entries) fragment.append(createEntryCard(entry));
    grid.append(fragment);
  }

  async function refreshSections() {
    const result = await apiCall("getSections");
    if (!result.ok) throw new Error(result.error || "Could not load lists.");
    state.sections = result.sections || [];
    byId("entry-count").textContent = String(result.count || 0);
    if (state.activeSectionId !== null && !state.sections.some((section) => section.id === state.activeSectionId)) {
      state.activeSectionId = null;
    }
    renderSections();
  }

  function renderSections() {
    const nav = byId("custom-sections");
    nav.replaceChildren();
    const mobileSelect = byId("mobile-section-select");
    mobileSelect.replaceChildren();
    const allOption = document.createElement("option");
    allOption.value = "all";
    allOption.textContent = "All entries";
    mobileSelect.append(allOption);
    const allButton = byId("all-entries-button");
    allButton.classList.toggle("active", state.activeSectionId === null);
    if (state.activeSectionId === null) allButton.setAttribute("aria-current", "page");
    else allButton.removeAttribute("aria-current");
    for (const section of state.sections) {
      const option = document.createElement("option");
      option.value = String(section.id);
      option.textContent = section.name;
      mobileSelect.append(option);
      const row = document.createElement("div");
      row.className = "section-nav-row";
      const button = document.createElement("button");
      button.type = "button";
      button.className = `nav-item section-nav-button${state.activeSectionId === section.id ? " active" : ""}`;
      button.setAttribute("aria-current", state.activeSectionId === section.id ? "page" : "false");
      button.append(svgIcon(section.icon, "ui-icon nav-glyph"));
      const label = document.createElement("span");
      label.textContent = section.name;
      const count = document.createElement("span");
      count.className = "nav-count";
      count.textContent = String(section.count);
      button.append(label, count);
      button.addEventListener("click", () => selectSection(section.id));
      const edit = makeButton("", "icon-button section-edit-button", () => openSectionDialog(section), `Edit ${section.name}`);
      edit.setAttribute("aria-label", `Edit ${section.name}`);
      edit.append(svgIcon("edit"));
      row.append(button, edit);
      nav.append(row);
    }
    const activeSection = state.sections.find((section) => section.id === state.activeSectionId);
    mobileSelect.value = activeSection ? String(activeSection.id) : "all";
    byId("collection-title").textContent = activeSection ? activeSection.name : "All entries";
    const mobileAction = byId("mobile-list-action");
    mobileAction.textContent = activeSection ? "Edit list" : "Add list";
    mobileAction.setAttribute("aria-label", activeSection ? `Edit ${activeSection.name}` : "Add list");
  }

  async function selectSection(sectionId) {
    state.activeSectionId = sectionId;
    renderSections();
    mainScroll.scrollTop = 0;
    await refreshEntries(true);
  }

  function renderSectionIconChoices(selectedIcon = "folder") {
    const options = byId("section-icon-options");
    options.replaceChildren();
    for (const iconName of sectionIconNames) {
      const choice = document.createElement("button");
      choice.type = "button";
      choice.className = "section-icon-choice";
      choice.dataset.icon = iconName;
      choice.title = iconName[0].toUpperCase() + iconName.slice(1);
      choice.setAttribute("aria-label", choice.title);
      choice.setAttribute("aria-pressed", String(iconName === selectedIcon));
      choice.append(svgIcon(iconName));
      choice.addEventListener("click", () => {
        state.sectionIcon = iconName;
        renderSectionIconChoices(iconName);
      });
      options.append(choice);
    }
  }

  function openSectionDialog(section = null) {
    const form = byId("section-form");
    form.reset();
    form.dataset.sectionId = section ? String(section.id) : "";
    byId("section-dialog-title").textContent = section ? "Edit list" : "Create list";
    byId("save-section-button").textContent = section ? "Save changes" : "Create list";
    byId("delete-section-button").classList.toggle("is-hidden", !section);
    byId("section-error").textContent = "";
    byId("section-name").value = section ? section.name : "";
    state.sectionIcon = section ? section.icon : "folder";
    renderSectionIconChoices(state.sectionIcon);
    byId("section-dialog").showModal();
    byId("section-name").focus();
  }

  function renderEntrySectionOptions(selectedIds = []) {
    const fieldset = byId("entry-section-fieldset");
    const options = byId("entry-sections");
    options.replaceChildren();
    fieldset.classList.toggle("is-hidden", state.sections.length === 0);
    for (const section of state.sections) {
      const label = document.createElement("label");
      label.className = "section-assignment-option";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = String(section.id);
      checkbox.checked = selectedIds.includes(section.id);
      const name = document.createElement("span");
      name.textContent = section.name;
      label.append(checkbox, name);
      options.append(label);
    }
  }

  function bindCardDrag(grip, card) {
    grip.addEventListener("dragstart", (event) => {
      if (sortSelect.value !== "custom") {
        event.preventDefault();
        return;
      }
      state.draggingEntryId = Number(card.dataset.entryId);
      event.dataTransfer.effectAllowed = "move";
      event.dataTransfer.setData("text/plain", String(state.draggingEntryId));
      card.classList.add("is-dragging");
    });
    card.addEventListener("dragover", (event) => {
      if (state.draggingEntryId === null || Number(card.dataset.entryId) === state.draggingEntryId) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = "move";
      card.classList.add("drag-target");
    });
    card.addEventListener("dragleave", (event) => {
      if (!card.contains(event.relatedTarget)) card.classList.remove("drag-target");
    });
    card.addEventListener("drop", async (event) => {
      event.preventDefault();
      card.classList.remove("drag-target");
      const from = state.draggingEntryId;
      state.draggingEntryId = null;
      if (from !== null) await moveEntryTo(from, Number(card.dataset.entryId));
    });
    grip.addEventListener("dragend", () => {
      state.draggingEntryId = null;
      document.querySelectorAll(".entry-card.is-dragging, .entry-card.drag-target").forEach((item) => {
        item.classList.remove("is-dragging", "drag-target");
      });
    });
  }

  async function moveEntryTo(entryId, targetId) {
    const from = state.orderItems.findIndex((entry) => entry.id === entryId);
    const to = state.orderItems.findIndex((entry) => entry.id === targetId);
    if (from < 0 || to < 0 || from === to) return;
    const previousOrder = [...state.orderItems];
    const [moved] = state.orderItems.splice(from, 1);
    state.orderItems.splice(to, 0, moved);
    try {
      const result = await apiCall(
        "saveCustomOrder", state.orderItems.map((entry) => entry.id), state.activeSectionId,
      );
      if (state.locked) return;
      if (!result.ok) throw new Error(result.error || "Could not save this order.");
      await refreshEntries(true);
    } catch (error) {
      state.orderItems = previousOrder;
      toast(error.message || "Could not save this order.", true);
      await refreshEntries(true);
    }
  }

  function createEntryCard(entry) {
    const card = document.createElement("article");
    card.className = "entry-card";
    card.dataset.entryId = String(entry.id);

    const heading = document.createElement("div");
    heading.className = "card-heading";
    const grip = document.createElement("button");
    grip.type = "button";
    grip.className = `card-grip${sortSelect.value === "custom" ? "" : " is-hidden"}`;
    grip.draggable = sortSelect.value === "custom";
    grip.title = "Drag to reorder";
    grip.setAttribute("aria-label", `Drag ${entry.title || "entry"} to reorder`);
    grip.append(svgIcon("grip"));
    bindCardDrag(grip, card);
    heading.append(grip);

    const icon = document.createElement("div");
    icon.className = "entry-icon";
    icon.append(svgIcon("key", "entry-fallback-icon"));
    if (entry.hasIcon) {
      icon.dataset.iconId = String(entry.id);
      iconObserver.observe(icon);
    }

    const titleBlock = document.createElement("div");
    titleBlock.className = "card-title-block";
    const title = document.createElement("div");
    title.className = "card-title";
    title.textContent = entry.title || "(No title)";
    const subtitle = document.createElement("div");
    subtitle.className = "card-subtitle";
    subtitle.textContent = entry.username || "No username";
    titleBlock.append(title, subtitle);
    heading.append(icon, titleBlock);

    const pin = document.createElement("button");
    pin.type = "button";
    pin.className = `card-pin-button${entry.pinned ? " is-pinned" : ""}`;
    pin.title = entry.pinned ? "Unpin from tray" : "Pin to tray";
    pin.setAttribute("aria-label", pin.title);
    pin.setAttribute("aria-pressed", String(Boolean(entry.pinned)));
    pin.append(svgIcon("pin"));
    pin.addEventListener("click", async () => {
      pin.disabled = true;
      try {
        const result = await apiCall("setEntryPinned", entry.id, !entry.pinned);
        if (state.locked) return;
        if (!result.ok) throw new Error(result.error || "Could not update tray pin.");
        entry.pinned = result.pinned;
        pin.classList.toggle("is-pinned", entry.pinned);
        pin.title = entry.pinned ? "Unpin from tray" : "Pin to tray";
        pin.setAttribute("aria-label", pin.title);
        pin.setAttribute("aria-pressed", String(entry.pinned));
      } catch (error) { toast(error.message || "Could not update tray pin.", true); }
      finally { pin.disabled = false; }
    });
    heading.append(pin);
    card.append(heading);

    const divider = document.createElement("div");
    divider.className = "card-divider";
    card.append(divider);

    const usernameRow = document.createElement("div");
    usernameRow.className = "credential-row";
    const usernameLabel = document.createElement("span");
    usernameLabel.className = "credential-label";
    usernameLabel.textContent = "Username";
    usernameRow.append(usernameLabel);
    usernameRow.append(makeButton(entry.username || "Not set", "credential-value", async () => {
      if (!entry.username) return;
      try { await apiCall("copyUsername", entry.id); toast("Username copied. Clipboard clears in 30 seconds."); }
      catch (error) { toast(error.message, true); }
    }, "Copy username"));
    const copyUsername = makeButton("", "copy-mini", async () => {
      try { await apiCall("copyUsername", entry.id); toast("Username copied. Clipboard clears in 30 seconds."); }
      catch (error) { toast(error.message, true); }
    }, "Copy username");
    copyUsername.append(svgIcon("copy"));
    usernameRow.append(copyUsername);
    card.append(usernameRow);

    const passwordRow = document.createElement("div");
    passwordRow.className = "credential-row";
    const passwordLabel = document.createElement("span");
    passwordLabel.className = "credential-label";
    passwordLabel.textContent = "Password";
    passwordRow.append(passwordLabel);
    const passwordMask = String.fromCharCode(8226).repeat(10);
    const passwordValue = makeButton(passwordMask, "credential-value", async () => {
      try { await apiCall("copyPassword", entry.id); toast("Password copied. Clipboard clears in 30 seconds."); }
      catch (error) { toast(error.message, true); }
    }, "Copy password");
    passwordRow.append(passwordValue);

    const revealButton = makeButton("", "copy-mini", async (event) => {
      const button = event.currentTarget;
      if (button.dataset.revealed === "true") {
        passwordValue.textContent = passwordMask;
        button.dataset.revealed = "false";
        button.title = "Reveal password";
        button.setAttribute("aria-label", "Reveal password");
        button.replaceChildren(svgIcon("eye"));
        const timer = state.revealTimers.get(entry.id);
        if (timer) window.clearTimeout(timer);
        state.revealTimers.delete(entry.id);
        return;
      }
      try {
        const result = await apiCall("getPassword", entry.id);
        if (state.locked) return;
        passwordValue.textContent = result.password || "(empty)";
        button.dataset.revealed = "true";
        button.title = "Hide password";
        button.setAttribute("aria-label", "Hide password");
        button.replaceChildren(svgIcon("eyeOff"));
        state.revealTimers.set(entry.id, window.setTimeout(() => {
          passwordValue.textContent = passwordMask;
          button.dataset.revealed = "false";
          button.title = "Reveal password";
          button.setAttribute("aria-label", "Reveal password");
          button.replaceChildren(svgIcon("eye"));
          state.revealTimers.delete(entry.id);
        }, 20000));
      } catch (error) { toast(error.message, true); }
    }, "Reveal password");
    revealButton.setAttribute("aria-label", "Reveal password");
    revealButton.append(svgIcon("eye"));
    passwordRow.append(revealButton);
    card.append(passwordRow);

    const actions = document.createElement("div");
    actions.className = "card-actions";
    if (entry.hasNotes) {
      const notesButton = makeButton("Notes", "card-action notes-action", async () => {
        try {
          const result = await apiCall("getNotes", entry.id);
          if (state.locked) return;
          byId("notes-title").textContent = entry.title || "Entry notes";
          byId("notes-body").textContent = result.notes || "No notes saved.";
          byId("notes-dialog").showModal();
        } catch (error) { toast(error.message, true); }
      });
      notesButton.prepend(svgIcon("notes", "ui-icon action-icon"));
      actions.append(notesButton);
    }
    const editButton = makeButton("Edit", "card-action", () => openEntryDialog(entry.id));
    editButton.prepend(svgIcon("edit", "ui-icon action-icon"));
    actions.append(editButton);
    const deleteButton = makeButton("Delete", "card-action delete", async () => {
      const confirmed = await confirmAction("Delete this entry?", `“${entry.title || "Untitled entry"}” will be removed from your vault.`, "Delete entry");
      if (!confirmed) return;
      try {
        await apiCall("deleteEntry", entry.id);
        if (state.locked) return;
        toast("Entry deleted.");
        await refreshSections();
        await refreshEntries(true);
      } catch (error) { toast(error.message, true); }
    });
    deleteButton.prepend(svgIcon("trash", "ui-icon action-icon"));
    actions.append(deleteButton);
    card.append(actions);
    return card;
  }
  const iconObserver = new IntersectionObserver((items) => {
    for (const item of items) {
      if (!item.isIntersecting) continue;
      iconObserver.unobserve(item.target);
      const id = Number(item.target.dataset.iconId);
      if (state.icons.has(id)) {
        applyIcon(item.target, state.icons.get(id));
        continue;
      }
      apiCall("getIcon", id).then((data) => {
        if (state.locked) return;
        state.icons.set(id, data || "");
        if (data && item.target.isConnected) applyIcon(item.target, data);
      }).catch(() => {});
    }
  }, { root: mainScroll, rootMargin: "180px" });

  function applyIcon(container, data) {
    if (!data) return;
    const image = document.createElement("img");
    image.alt = "";
    image.src = data;
    container.classList.add("has-image");
    container.replaceChildren(image);
  }

  async function openEntryDialog(id = null) {
    byId("entry-error").textContent = "";
    entryForm.reset();
    byId("entry-password").type = "password";
    byId("entry-dialog-title").textContent = id ? "Edit entry" : "Add entry";
    byId("save-entry-button").textContent = id ? "Save changes" : "Save entry";
    byId("icon-button").disabled = !id;
    byId("icon-button").title = id ? "Choose and convert an image icon" : "Save the entry first to add an icon";
    entryForm.dataset.entryId = id ? String(id) : "";
    renderEntrySectionOptions(
      id ? [] : state.activeSectionId === null ? [] : [state.activeSectionId],
    );
    if (id) {
      try {
        const entry = await apiCall("getEntry", id);
        if (state.locked) return;
        byId("entry-title").value = entry.title || "";
        byId("entry-username").value = entry.username || "";
        byId("entry-password").value = entry.password || "";
        byId("entry-notes").value = entry.notes || "";
        renderEntrySectionOptions(entry.sectionIds || []);
        updateStrength();
      } catch (error) { toast(error.message, true); return; }
    } else {
      updateStrength();
    }
    entryDialog.showModal();
    byId("entry-title").focus();
  }

  function renderOrderList() {
    const list = byId("order-list");
    list.replaceChildren();
    state.orderItems.forEach((entry, index) => {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.className = `order-item${index === state.selectedOrderIndex ? " selected" : ""}`;
      button.textContent = `${index + 1}. ${entry.title || "(No title)"}`;
      button.addEventListener("click", () => {
        state.selectedOrderIndex = index;
        renderOrderList();
      });
      item.append(button);
      list.append(item);
    });
  }

  async function openOrderDialog() {
    byId("order-error").textContent = "";
    try {
      const result = await apiCall("getCustomOrder", state.activeSectionId);
      if (state.locked) return;
      if (!result.ok) throw new Error(result.error || "Could not load the entry order.");
      state.orderItems = result.entries || [];
      state.selectedOrderIndex = state.orderItems.length ? 0 : -1;
      renderOrderList();
      byId("save-order-button").disabled = state.orderItems.length === 0;
      byId("order-dialog").showModal();
    } catch (error) {
      toast(error.message || "Could not load the entry order.", true);
    }
  }

  function moveSelectedOrderItem(direction) {
    const from = state.selectedOrderIndex;
    const to = from + direction;
    if (from < 0 || to < 0 || to >= state.orderItems.length) return;
    [state.orderItems[from], state.orderItems[to]] = [state.orderItems[to], state.orderItems[from]];
    state.selectedOrderIndex = to;
    renderOrderList();
    byId("order-list").children[to]?.scrollIntoView({ block: "nearest" });
  }

  async function saveCustomOrder() {
    byId("order-error").textContent = "";
    const button = byId("save-order-button");
    button.disabled = true;
    try {
      const ids = state.orderItems.map((entry) => entry.id);
      const result = await apiCall("saveCustomOrder", ids, state.activeSectionId);
      if (state.locked) return;
      if (!result.ok) throw new Error(result.error || "Could not save this order.");
      sortSelect.value = "custom";
      byId("edit-order-button").classList.remove("is-hidden");
      byId("order-dialog").close();
      await refreshEntries(true);
    } catch (error) {
      byId("order-error").textContent = error.message || "Could not save this order.";
    } finally {
      button.disabled = false;
    }
  }

  function renderTrayOrder() {
    const list = byId("tray-order-list");
    list.replaceChildren();
    state.trayOrderItems.forEach((entry, index) => {
      const item = document.createElement("li");
      item.className = "draggable-order-item";
      item.dataset.orderIndex = String(index);
      const grip = document.createElement("button");
      grip.type = "button";
      grip.className = "order-grip";
      grip.draggable = true;
      grip.title = "Drag to reorder";
      grip.setAttribute("aria-label", `Drag ${entry.title} to reorder`);
      grip.append(svgIcon("grip"));
      grip.addEventListener("dragstart", (event) => {
        state.draggingTrayIndex = index;
        event.dataTransfer.effectAllowed = "move";
        event.dataTransfer.setData("text/plain", String(index));
        item.classList.add("is-dragging");
      });
      grip.addEventListener("dragend", () => {
        state.draggingTrayIndex = -1;
        list.querySelectorAll(".is-dragging, .drag-target").forEach((row) => {
          row.classList.remove("is-dragging", "drag-target");
        });
      });
      item.addEventListener("dragover", (event) => {
        if (state.draggingTrayIndex < 0 || state.draggingTrayIndex === index) return;
        event.preventDefault();
        event.dataTransfer.dropEffect = "move";
        item.classList.add("drag-target");
      });
      item.addEventListener("dragleave", (event) => {
        if (!item.contains(event.relatedTarget)) item.classList.remove("drag-target");
      });
      item.addEventListener("drop", (event) => {
        event.preventDefault();
        item.classList.remove("drag-target");
        const from = state.draggingTrayIndex;
        state.draggingTrayIndex = -1;
        if (from < 0 || from === index) return;
        const [moved] = state.trayOrderItems.splice(from, 1);
        state.trayOrderItems.splice(index, 0, moved);
        renderTrayOrder();
      });
      const label = document.createElement("span");
      label.className = "order-item";
      label.textContent = `${index + 1}. ${entry.title}`;
      item.append(grip, label);
      list.append(item);
    });
    byId("save-tray-order-button").disabled = state.trayOrderItems.length === 0;
  }

  async function openTrayOrderDialog() {
    byId("tray-order-error").textContent = "";
    try {
      const result = await apiCall("getPinnedOrder");
      if (state.locked) return;
      if (!result.ok) throw new Error(result.error || "Could not load pinned entries.");
      state.trayOrderItems = result.entries || [];
      renderTrayOrder();
      byId("tray-order-dialog").showModal();
    } catch (error) {
      toast(error.message || "Could not load the tray order.", true);
    }
  }

  async function saveTrayOrder() {
    const button = byId("save-tray-order-button");
    button.disabled = true;
    byId("tray-order-error").textContent = "";
    try {
      const result = await apiCall("savePinnedOrder", state.trayOrderItems.map((entry) => entry.id));
      if (state.locked) return;
      if (!result.ok) throw new Error(result.error || "Could not save the tray order.");
      byId("tray-order-dialog").close();
      toast("Tray order saved.");
    } catch (error) {
      byId("tray-order-error").textContent = error.message || "Could not save the tray order.";
    } finally { button.disabled = state.trayOrderItems.length === 0; }
  }

  function updateStrength() {
    const password = byId("entry-password").value;
    let score = 0;
    if (password.length >= 12) score += 2;
    if (/[A-Z]/.test(password)) score++;
    if (/[a-z]/.test(password)) score++;
    if (/\d/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;
    const strength = !password ? "" : score < 3 ? "Weak" : score < 5 ? "Medium" : "Strong";
    const line = byId("password-strength");
    line.dataset.strength = strength;
    line.querySelector("small").textContent = strength ? `Strength: ${strength}` : "Strength";
  }

  async function submitEntry(event) {
    event.preventDefault();
    const title = byId("entry-title").value.trim();
    if (!title) {
      byId("entry-error").textContent = "Give this entry a name first.";
      return;
    }
    const entryId = entryForm.dataset.entryId ? Number(entryForm.dataset.entryId) : null;
    const entry = {
      id: entryId,
      title,
      username: byId("entry-username").value,
      password: byId("entry-password").value,
      notes: byId("entry-notes").value,
      sectionIds: [...byId("entry-sections").querySelectorAll('input[type="checkbox"]:checked')]
        .map((checkbox) => Number(checkbox.value)),
    };
    byId("save-entry-button").disabled = true;
    try {
      const result = await apiCall("saveEntry", entry);
      if (state.locked) return;
      if (!result.ok) throw new Error(result.error || "Could not save this entry.");
      entryDialog.close();
      toast(entryId ? "Entry updated." : "Entry saved.");
      await refreshSections();
      await refreshEntries(true);
    } catch (error) {
      byId("entry-error").textContent = error.message || "Could not save this entry.";
    } finally {
      byId("save-entry-button").disabled = false;
    }
  }

  function showDialog(id) {
    const dialog = byId(id);
    if (!dialog.open) dialog.showModal();
  }

  async function openAction(action) {
    try {
      const result = await apiCall("openAction", action);
      if (!result.ok) throw new Error(result.error || "Could not open this screen.");
      if (result.action === "Settings") {
        const settings = await apiCall("getSettings");
        byId("setting-launch").checked = settings.launchWithWindows;
        byId("setting-tray").checked = settings.minimizeToTray;
        byId("setting-updates").checked = settings.checkUpdates;
        byId("settings-theme").value = settings.theme;
        const fullyEncrypted = Number(settings.encryptionVersion) >= 2;
        byId("encryption-status").textContent = fullyEncrypted
          ? settings.encryptionCleanupPending
            ? "Usernames, notes, and passwords are encrypted. Database cleanup will retry when Black Hole starts."
            : "Usernames, notes, and passwords are encrypted. Entry names remain visible for sorting and tray labels."
          : "Usernames and notes are readable in this older format. Passwords are encrypted; entry names stay visible for sorting and tray labels.";
        byId("encryption-upgrade-options").classList.toggle("is-hidden", fullyEncrypted);
        applyEncryptionWarning(settings.encryptionVersion, settings.encryptionCleanupPending);
        byId("settings-error").textContent = "";
        showDialog("settings-dialog");
      } else if (result.action === "Show Sync Key") {
        byId("sync-key-form").reset();
        byId("sync-key-error").textContent = "";
        byId("sync-key-result").classList.add("is-hidden");
        byId("reveal-sync-key").classList.remove("is-hidden");
        showDialog("sync-key-dialog");
      } else if (result.action === "Import") {
        byId("import-error").textContent = "";
        showDialog("import-dialog");
      } else if (result.action === "Export") {
        byId("export-form").reset();
        byId("export-error").textContent = "";
        showDialog("export-dialog");
      } else if (result.action === "About") {
        const about = await apiCall("getAbout");
        byId("about-version").textContent = `Version ${about.version}`;
        byId("about-license").textContent = about.license;
        showDialog("about-dialog");
      }
    } catch (error) { toast(error.message || "Could not open this screen.", true); }
  }

  function updateSetting(input, name, value = input.checked) {
    input.disabled = true;
    apiCall("updateSetting", name, value).then((result) => {
      if (!result.ok) throw new Error(result.error || "Could not save setting.");
      if (name === "theme") setTheme(value);
    }).catch((error) => toast(error.message, true)).finally(() => { input.disabled = false; });
  }

  async function checkForUpdates(notify = true) {
    byId("check-updates-button").disabled = true;
    byId("update-status").textContent = "Checking for updates…";
    byId("open-release-button").classList.add("is-hidden");
    try {
      const result = await apiCall("checkForUpdates");
      if (!result.ok) throw new Error(result.error || "Could not check for updates.");
      byId("update-status").textContent = result.available
        ? `Version ${result.latest} is available (current: ${result.current}).`
        : `You are using the latest version (${result.current}).`;
      byId("open-release-button").classList.toggle("is-hidden", !result.available);
      if (result.available && notify) toast(`Black Hole ${result.latest} is available.`);
    } catch (error) {
      byId("update-status").textContent = error.message;
    } finally { byId("check-updates-button").disabled = false; }
  }

  async function selectSpreadsheet() {
    byId("import-error").textContent = "";
    try {
      const result = await apiCall("selectSpreadsheet");
      if (result.cancelled) return;
      if (!result.ok) throw new Error(result.error || "Could not read spreadsheet.");
      state.importColumns = result.columns;
      const options = (select, includeNone) => {
        select.replaceChildren();
        if (includeNone) {
          const none = document.createElement("option");
          none.value = "";
          none.textContent = "Not included";
          select.append(none);
        }
        for (const column of result.columns) {
          const option = document.createElement("option");
          option.value = column;
          option.textContent = column;
          select.append(option);
        }
      };
      options(byId("map-title"), false);
      options(byId("map-username"), true);
      options(byId("map-password"), true);
      options(byId("map-notes"), true);
      const pick = (select, patterns) => {
        const found = result.columns.find((column) => patterns.some((pattern) => column.toLowerCase().includes(pattern)));
        if (found) select.value = found;
      };
      pick(byId("map-title"), ["title", "name", "site", "account"]);
      pick(byId("map-username"), ["username", "user", "email", "login"]);
      pick(byId("map-password"), ["password", "pass"]);
      pick(byId("map-notes"), ["note", "comment"]);
      byId("column-map-error").textContent = "";
      showDialog("column-map-dialog");
    } catch (error) { byId("import-error").textContent = error.message; }
  }

  function downloadExport(result) {
    const binary = atob(result.data);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
    const url = URL.createObjectURL(new Blob([bytes], { type: result.mime }));
    const link = document.createElement("a");
    link.href = url;
    link.download = result.filename;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function setWindowMaximized(maximized) {
    const isMaximized = Boolean(maximized);
    document.body.classList.toggle("window-is-maximized", isMaximized);
    const titlebar = byId("window-titlebar");
    titlebar.classList.toggle("is-maximized", isMaximized);
    titlebar.querySelector(".titlebar-title").classList.toggle("pywebview-drag-region", !isMaximized);
    byId("window-maximize").setAttribute("aria-label", isMaximized ? "Restore window" : "Maximize window");
  }

  function openChangePasswordDialog() {
    byId("change-password-form").reset();
    byId("change-password-error").textContent = "";
    showDialog("change-password-dialog");
  }

  function openResetDialog() {
    byId("reset-form").reset();
    byId("reset-error").textContent = "";
    showDialog("reset-dialog");
  }

  function confirmAction(title, copy, buttonText) {
    if (confirmResolver) confirmResolver(false);
    byId("confirm-title").textContent = title;
    byId("confirm-copy").textContent = copy;
    byId("confirm-accept").textContent = buttonText;
    showDialog("confirm-dialog");
    return new Promise((resolve) => { confirmResolver = resolve; });
  }

  function bindEvents() {
    mainScroll.addEventListener("scroll", updateScrollTopButton, { passive: true });
    window.addEventListener("resize", updateScrollTopButton);
    scrollTopButton.addEventListener("click", () => mainScroll.scrollTo({ top: 0, behavior: "smooth" }));
    byId("unlock-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("unlock-error").textContent = "";
      const button = event.currentTarget.querySelector("button[type=submit]");
      button.disabled = true;
      try {
        if (state.pendingTrayCopy !== null) {
          const result = await apiCall(
            "copyPinnedPasswordFromTray",
            state.pendingTrayCopy,
            byId("master-password").value,
          );
          if (!result.ok) throw new Error(result.error || "Could not copy that password.");
          state.pendingTrayCopy = null;
          lockVault();
          return;
        }
        const result = await apiCall("unlock", byId("master-password").value);
        if (!result.ok) throw new Error(result.error || "Incorrect master password.");
        await enterVault();
      } catch (error) { byId("unlock-error").textContent = error.message; }
      finally { button.disabled = false; }
    });
    byId("setup-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const submit = event.currentTarget.querySelector("button[type=submit]");
      byId("setup-error").textContent = "";
      submit.disabled = true;
      try {
        const result = await apiCall("createVault", byId("setup-password").value, byId("setup-confirm").value, state.newVaultDirectory);
        if (!result.ok) throw new Error(result.error || "Could not create the vault.");
        await enterVault();
        toast("Vault created.");
      } catch (error) { byId("setup-error").textContent = error.message; }
      finally { submit.disabled = false; }
    });
    byId("choose-folder-button").addEventListener("click", async () => {
      byId("setup-error").textContent = "";
      try {
        const directory = await apiCall("chooseVaultFolder");
        if (directory) {
          state.newVaultDirectory = directory;
          byId("setup-location").value = directory;
          byId("setup-location").title = directory;
        }
      } catch (error) { byId("setup-error").textContent = error.message; }
    });
    byId("show-import-vault").addEventListener("click", showVaultImportForm);
    byId("back-to-setup").addEventListener("click", () => {
      byId("import-vault-form").classList.add("is-hidden");
      byId("setup-form").classList.remove("is-hidden");
      byId("lock-title").textContent = "Create your vault";
      byId("lock-copy").textContent = "Choose a strong master password to protect your entries.";
    });
    byId("choose-vault-button").addEventListener("click", async () => {
      byId("import-vault-error").textContent = "";
      try {
        const path = await apiCall("chooseVaultFile");
        if (path) {
          state.vaultPath = path;
          byId("import-vault-path").value = path.split(/[\\/]/).pop();
          byId("import-vault-path").title = path;
        }
      } catch (error) { byId("import-vault-error").textContent = error.message; }
    });
    byId("import-vault-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const submit = event.currentTarget.querySelector("button[type=submit]");
      byId("import-vault-error").textContent = "";
      submit.disabled = true;
      try {
        if (!state.vaultPath) throw new Error("Choose a vault file first.");
        const result = await apiCall("importVault", state.vaultPath, byId("import-sync-key").value.trim(), byId("import-master-password").value);
        if (!result.ok) throw new Error(result.error || "Could not import the vault.");
        await enterVault();
        toast("Vault imported.");
      } catch (error) { byId("import-vault-error").textContent = error.message; }
      finally { submit.disabled = false; }
    });
    byId("unlock-show").addEventListener("click", () => {
      const input = byId("master-password");
      input.type = input.type === "password" ? "text" : "password";
    });
    byId("add-button").addEventListener("click", () => openEntryDialog());
    byId("empty-add-button").addEventListener("click", () => openEntryDialog());
    byId("all-entries-button").addEventListener("click", () => selectSection(null));
    byId("add-section-button").addEventListener("click", () => openSectionDialog());
    byId("mobile-section-select").addEventListener("change", (event) => {
      const value = event.currentTarget.value;
      selectSection(value === "all" ? null : Number(value));
    });
    byId("mobile-list-action").addEventListener("click", () => {
      const section = state.sections.find((item) => item.id === state.activeSectionId);
      openSectionDialog(section || null);
    });
    byId("section-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = byId("save-section-button");
      button.disabled = true;
      byId("section-error").textContent = "";
      const id = byId("section-form").dataset.sectionId;
      try {
        const result = await apiCall("saveSection", {
          id: id ? Number(id) : null,
          name: byId("section-name").value.trim(),
          icon: state.sectionIcon,
        });
        if (state.locked) return;
        if (!result.ok) throw new Error(result.error || "Could not save this list.");
        if (!id) state.activeSectionId = result.section.id;
        await refreshSections();
        byId("section-dialog").close();
        await refreshEntries(true);
      } catch (error) {
        byId("section-error").textContent = error.message || "Could not save this list.";
      } finally { button.disabled = false; }
    });
    byId("delete-section-button").addEventListener("click", async () => {
      const id = Number(byId("section-form").dataset.sectionId);
      const section = state.sections.find((item) => item.id === id);
      const accepted = await confirmAction(
        "Delete this list?",
        `${section ? section.name : "This list"} will be removed. Its password cards will stay in All Entries and in any other lists.`,
        "Delete list",
      );
      if (!accepted) return;
      try {
        const result = await apiCall("deleteSection", id);
        if (!result.ok) throw new Error(result.error || "Could not delete this list.");
        if (state.activeSectionId === id) state.activeSectionId = null;
        byId("section-dialog").close();
        await refreshSections();
        await refreshEntries(true);
      } catch (error) {
        byId("section-error").textContent = error.message || "Could not delete this list.";
      }
    });
    byId("edit-order-button").addEventListener("click", openOrderDialog);
    byId("order-up-button").addEventListener("click", () => moveSelectedOrderItem(-1));
    byId("order-down-button").addEventListener("click", () => moveSelectedOrderItem(1));
    byId("save-order-button").addEventListener("click", saveCustomOrder);
    byId("settings-button").addEventListener("click", () => openAction("Settings"));
    byId("manage-tray-order-button").addEventListener("click", openTrayOrderDialog);
    byId("save-tray-order-button").addEventListener("click", saveTrayOrder);
    byId("review-encryption-button").addEventListener("click", () => openAction("Settings"));
    byId("more-button").addEventListener("click", () => {
      const menu = byId("more-menu");
      const open = menu.classList.contains("is-hidden");
      menu.classList.toggle("is-hidden", !open);
      byId("more-button").setAttribute("aria-expanded", String(open));
    });
    byId("more-menu").addEventListener("click", (event) => {
      const button = event.target.closest("button[data-action]");
      if (!button) return;
      byId("more-menu").classList.add("is-hidden");
      byId("more-button").setAttribute("aria-expanded", "false");
      openAction(button.dataset.action);
    });
    byId("window-minimize").addEventListener("click", () => apiCall("minimizeWindow").catch((error) => toast(error.message, true)));
    byId("window-maximize").addEventListener("click", async () => {
      try { setWindowMaximized(await apiCall("toggleMaximizeWindow")); }
      catch (error) { toast(error.message, true); }
    });
    byId("window-close").addEventListener("click", () => apiCall("closeWindow").catch((error) => toast(error.message, true)));
    document.querySelectorAll("[data-resize-edge]").forEach((handle) => {
      handle.addEventListener("pointerdown", (event) => {
        if (event.button !== 0) return;
        event.preventDefault();
        apiCall("beginWindowResize", handle.dataset.resizeEdge).catch((error) => toast(error.message, true));
      });
    });
    byId("confirm-accept").addEventListener("click", () => {
      const resolve = confirmResolver;
      confirmResolver = null;
      byId("confirm-dialog").close();
      if (resolve) resolve(true);
    });
    byId("confirm-cancel").addEventListener("click", () => byId("confirm-dialog").close());
    byId("confirm-close").addEventListener("click", () => byId("confirm-dialog").close());
    byId("confirm-dialog").addEventListener("close", () => {
      const resolve = confirmResolver;
      confirmResolver = null;
      if (resolve) resolve(false);
    });
    byId("setting-launch").addEventListener("change", (event) => updateSetting(event.currentTarget, "launchWithWindows"));
    byId("setting-tray").addEventListener("change", (event) => updateSetting(event.currentTarget, "minimizeToTray"));
    byId("setting-updates").addEventListener("change", (event) => updateSetting(event.currentTarget, "checkUpdates"));
    byId("settings-theme").addEventListener("change", (event) => updateSetting(event.currentTarget, "theme", event.currentTarget.value));
    byId("check-updates-button").addEventListener("click", () => checkForUpdates(true));
    byId("open-release-button").addEventListener("click", async () => {
      try { await apiCall("openReleasePage"); }
      catch (error) { toast(error.message, true); }
    });
    byId("settings-sync-key").addEventListener("click", () => openAction("Show Sync Key"));
    byId("settings-change-password").addEventListener("click", openChangePasswordDialog);
    byId("settings-encrypt-vault").addEventListener("click", async (event) => {
      const button = event.currentTarget;
      const exportBackup = byId("backup-before-encryption").checked;
      const accepted = await confirmAction(
        "Convert this vault to the newer format?",
        exportBackup
          ? "Black Hole will first ask where to save a version 1 backup, then encrypt usernames and notes. Entry names remain visible. Older Black Hole releases cannot read the converted vault."
          : "This encrypts usernames and notes in place. Entry names remain visible. Older Black Hole releases cannot read the converted vault. Continue without exporting a backup?",
        "Encrypt data",
      );
      if (!accepted) return;
      button.disabled = true;
      byId("settings-error").textContent = "";
      try {
        if (exportBackup) {
          const backup = await apiCall("exportLegacyVaultBackup");
          if (backup.cancelled) return;
          if (!backup.ok) throw new Error(backup.error || "Could not export a legacy backup.");
        }
        const result = await apiCall("upgradeVaultEncryption");
        if (!result.ok) throw new Error(result.error || "Could not encrypt the vault.");
        byId("encryption-status").textContent = result.cleanupPending
          ? "Usernames, notes, and passwords are encrypted. Database cleanup will retry when Black Hole starts."
          : "Usernames, notes, and passwords are encrypted. Entry names remain visible for sorting and tray labels.";
        byId("encryption-upgrade-options").classList.add("is-hidden");
        applyEncryptionWarning(2, result.cleanupPending);
        toast(result.cleanupPending ? "Encryption upgraded; database cleanup will retry on restart." : exportBackup ? "Legacy backup exported; vault encryption upgraded." : "Vault data encryption upgraded.", Boolean(result.cleanupPending));
      } catch (error) {
        byId("settings-error").textContent = error.message || "Could not encrypt the vault.";
      } finally { button.disabled = false; }
    });
    byId("settings-reset").addEventListener("click", openResetDialog);
    byId("sync-key-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("sync-key-error").textContent = "";
      try {
        const result = await apiCall("getSyncKey", byId("sync-verify-password").value);
        byId("sync-verify-password").value = "";
        if (!result.ok) throw new Error(result.error || "Could not verify password.");
        byId("sync-key-value").value = result.key;
        byId("sync-key-result").classList.remove("is-hidden");
        byId("reveal-sync-key").classList.add("is-hidden");
      } catch (error) { byId("sync-key-error").textContent = error.message; }
    });
    byId("copy-sync-key").addEventListener("click", async () => {
      try {
        const result = await apiCall("copyText", byId("sync-key-value").value);
        if (!result.ok) throw new Error(result.error || "Could not copy the sync key.");
        toast("Sync key copied. Clipboard clears after 30 seconds.");
      } catch (error) { toast(error.message || "Could not copy the sync key.", true); }
    });
    byId("change-password-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("change-password-error").textContent = "";
      try {
        const result = await apiCall("changeMasterPassword", byId("current-master-password").value,
          byId("new-master-password").value, byId("confirm-master-password").value);
        if (!result.ok) throw new Error(result.error || "Could not change master password.");
        byId("change-password-dialog").close();
        toast("Master password changed.");
      } catch (error) { byId("change-password-error").textContent = error.message; }
    });
    byId("reset-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("reset-error").textContent = "";
      try {
        const result = await apiCall("resetApp", byId("reset-master-password").value);
        if (!result.ok) throw new Error(result.error || "Could not reset settings.");
        toast("Settings reset.");
      } catch (error) { byId("reset-error").textContent = error.message; }
    });
    byId("import-spreadsheet-button").addEventListener("click", selectSpreadsheet);
    byId("import-icons-button").addEventListener("click", async () => {
      byId("import-error").textContent = "";
      try {
        const result = await apiCall("importIconBundle");
        if (result.cancelled) return;
        if (!result.ok) throw new Error(result.error || "Could not import icon pack.");
        byId("import-dialog").close();
        toast(`Imported ${result.count} icons.`);
        await refreshEntries(true);
      } catch (error) { byId("import-error").textContent = error.message; }
    });
    byId("import-singularity-button").addEventListener("click", () => {
      byId("singularity-form").reset();
      state.singularityPath = "";
      byId("singularity-path").value = "";
      byId("singularity-error").textContent = "";
      showDialog("singularity-dialog");
    });
    byId("choose-singularity-button").addEventListener("click", async () => {
      byId("singularity-error").textContent = "";
      try {
        const path = await apiCall("chooseSingularityFile");
        if (path) {
          state.singularityPath = path;
          byId("singularity-path").value = path.split(/[\\/]/).pop();
          byId("singularity-path").title = path;
        }
      } catch (error) { byId("singularity-error").textContent = error.message; }
    });
    byId("singularity-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("singularity-error").textContent = "";
      const submit = event.currentTarget.querySelector("button[type=submit]");
      submit.disabled = true;
      try {
        if (!state.singularityPath) throw new Error("Choose a Black Hole vault file first.");
        const result = await apiCall("exportForeignVault", state.singularityPath,
          byId("singularity-sync-key").value.trim(), byId("singularity-password").value,
          byId("singularity-format").value);
        byId("singularity-password").value = "";
        if (!result.ok) throw new Error(result.error || "Could not export this vault.");
        downloadExport(result);
        byId("singularity-dialog").close();
        byId("import-dialog").close();
        toast("Export download created.");
      } catch (error) { byId("singularity-error").textContent = error.message; }
      finally { submit.disabled = false; }
    });
    byId("column-map-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("column-map-error").textContent = "";
      const submit = event.currentTarget.querySelector("button[type=submit]");
      submit.disabled = true;
      try {
        const mapping = {
          title: byId("map-title").value,
          username: byId("map-username").value || null,
          password: byId("map-password").value || null,
          notes: byId("map-notes").value || null,
        };
        const result = await apiCall("importSpreadsheet", mapping);
        if (!result.ok) throw new Error(result.error || "Could not import entries.");
        byId("column-map-dialog").close();
        byId("import-dialog").close();
        toast(`Imported ${result.count} entries.`);
        await refreshEntries(true);
      } catch (error) { byId("column-map-error").textContent = error.message; }
      finally { submit.disabled = false; }
    });
    byId("export-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("export-error").textContent = "";
      const submit = event.currentTarget.querySelector("button[type=submit]");
      submit.disabled = true;
      try {
        const result = await apiCall("exportVault", byId("export-format").value, byId("export-master-password").value);
        byId("export-master-password").value = "";
        if (!result.ok) throw new Error(result.error || "Could not create export.");
        downloadExport(result);
        byId("export-dialog").close();
        toast("Export download created.");
      } catch (error) { byId("export-error").textContent = error.message; }
      finally { submit.disabled = false; }
    });
    document.addEventListener("pointerdown", (event) => {
      if (!event.target.closest(".menu-wrap")) {
        byId("more-menu").classList.add("is-hidden");
        byId("more-button").setAttribute("aria-expanded", "false");
      }
    });
    byId("theme-button").addEventListener("click", async () => {
      const theme = document.documentElement.dataset.theme === "light" ? "dark" : "light";
      setTheme(theme);
      try { await apiCall("setTheme", theme); }
      catch (error) { toast(error.message, true); }
    });
    searchInput.addEventListener("input", () => {
      window.clearTimeout(searchTimer);
      searchTimer = window.setTimeout(() => refreshEntries(true), 160);
    });
    sortSelect.addEventListener("change", () => {
      byId("edit-order-button").classList.toggle("is-hidden", sortSelect.value !== "custom");
      refreshEntries(true);
    });
    entryForm.addEventListener("submit", submitEntry);
    byId("entry-password").addEventListener("input", updateStrength);
    byId("generate-button").addEventListener("click", async () => {
      try {
        byId("entry-password").value = await apiCall("generatePassword");
        updateStrength();
      } catch (error) { toast(error.message, true); }
    });
    byId("icon-button").addEventListener("click", () => {
      const id = entryForm.dataset.entryId;
      if (!id) return;
      const input = byId("icon-file-input");
      input.dataset.entryId = id;
      input.value = "";
      input.click();
    });
    byId("icon-file-input").addEventListener("change", async (event) => {
      const input = event.currentTarget;
      const file = input.files && input.files[0];
      const id = Number(input.dataset.entryId);
      if (!file || !id) return;
      try {
        if (file.size > 50 * 1024 * 1024) throw new Error("Choose an image smaller than 50 MB.");
        const bytes = new Uint8Array(await file.arrayBuffer());
        let binary = "";
        const chunkSize = 0x8000;
        for (let index = 0; index < bytes.length; index += chunkSize) {
          binary += String.fromCharCode(...bytes.subarray(index, index + chunkSize));
        }
        const result = await apiCall("saveIcon", id, file.name, btoa(binary));
        if (!result.ok) throw new Error(result.error || "Could not save this image.");
        toast("Image converted and saved as PNG.");
        await refreshEntries(true);
      } catch (error) { toast(error.message, true); }
      finally { input.value = ""; }
    });
    document.querySelectorAll(".dialog-close, .dialog-cancel").forEach((button) => button.addEventListener("click", (event) => {
      event.currentTarget.closest("dialog")?.close();
    }));
    entryDialog.addEventListener("close", () => {
      entryForm.reset();
      byId("entry-password").type = "password";
      byId("entry-error").textContent = "";
      updateStrength();
    });
    document.addEventListener("keydown", (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        searchInput.focus();
      }
      if (event.key === "Escape") byId("more-menu").classList.add("is-hidden");
    });
    const sentinelObserver = new IntersectionObserver((items) => {
      if (items.some((item) => item.isIntersecting) && state.hasMore && !state.loading) refreshEntries(false);
    }, { root: mainScroll, rootMargin: "260px" });
    sentinelObserver.observe(byId("load-sentinel"));
  }

  bindEvents();
  window.applyTheme = setTheme;
  window.refreshEntries = refreshEntries;
  window.lockVault = lockVault;
  window.setWindowMaximized = setWindowMaximized;
  window.requestTrayUnlock = requestTrayUnlock;
  window.openAction = openAction;
  window.openChangePassword = openChangePasswordDialog;
  window.openResetDialog = openResetDialog;
  window.addEventListener("pywebviewready", initialize, { once: true });
  if (window.pywebview && window.pywebview.api) initialize();
})();
