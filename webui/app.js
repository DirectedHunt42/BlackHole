(() => {
  "use strict";

  const state = { initialized: false, locked: true, loading: false, pendingReset: false, hasMore: false, offset: 0, total: 0, icons: new Map(), revealTimers: new Map(), orderItems: [], selectedOrderIndex: -1, vaultPath: "", newVaultDirectory: "", singularityPath: "", importColumns: [], pendingTrayCopy: null };
  let confirmResolver = null;
  const byId = (id) => document.getElementById(id);
  const grid = byId("entry-grid");
  const mainScroll = byId("main-scroll");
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
  };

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
    state.pendingTrayCopy = null;
    byId("lock-brand-logo").classList.remove("is-hidden");
    byId("lock-entry-icon").classList.add("is-hidden");
    byId("lock-entry-icon").classList.remove("has-image");
    byId("lock-entry-icon").replaceChildren(svgIcon("key", "lock-entry-fallback"));
    if (confirmResolver) confirmResolver(false);
    confirmResolver = null;
    grid.replaceChildren();
    byId("entry-count").textContent = "0";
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
      "about-dialog", "import-dialog", "column-map-dialog", "export-dialog", "singularity-dialog", "confirm-dialog"]) {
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
        if (!status.locked) await refreshEntries(true);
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
      const result = await apiCall("getEntries", searchInput.value.trim(), sortSelect.value, state.offset);
      if (state.locked && !result.locked) return;
      if (result.locked) {
        setLocked(true);
        return;
      }
      applyEncryptionWarning(result.encryptionVersion, result.encryptionCleanupPending);
      state.total = result.total;
      state.offset = result.nextOffset;
      state.hasMore = result.hasMore;
      byId("entry-count").textContent = String(result.total);
      if (reset && result.total === 0) {
        byId("empty-title").textContent = searchInput.value.trim() ? "No matching entries" : "Your vault is empty";
        byId("empty-copy").textContent = searchInput.value.trim() ? "Try another name or clear your search." : "Add your first login and keep it close at hand.";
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

  function createEntryCard(entry) {
    const card = document.createElement("article");
    card.className = "entry-card";
    card.dataset.entryId = String(entry.id);

    const heading = document.createElement("div");
    heading.className = "card-heading";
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

    if (entry.pinned) {
      const pin = document.createElement("span");
      pin.className = "pin-mark";
      pin.append(svgIcon("pin", "ui-icon pin-icon"));
      pin.title = "Pinned to tray";
      heading.append(pin);
    }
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
    if (id) {
      try {
        const entry = await apiCall("getEntry", id);
        if (state.locked) return;
        byId("entry-title").value = entry.title || "";
        byId("entry-username").value = entry.username || "";
        byId("entry-password").value = entry.password || "";
        byId("entry-notes").value = entry.notes || "";
        byId("entry-pinned").checked = Boolean(entry.pinned);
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
      const result = await apiCall("getCustomOrder");
      if (state.locked) return;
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
      const result = await apiCall("saveCustomOrder", ids);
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
      pinned: byId("entry-pinned").checked,
    };
    byId("save-entry-button").disabled = true;
    try {
      const result = await apiCall("saveEntry", entry);
      if (state.locked) return;
      if (!result.ok) throw new Error(result.error || "Could not save this entry.");
      entryDialog.close();
      toast(entryId ? "Entry updated." : "Entry saved.");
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
    byId("edit-order-button").addEventListener("click", openOrderDialog);
    byId("order-up-button").addEventListener("click", () => moveSelectedOrderItem(-1));
    byId("order-down-button").addEventListener("click", () => moveSelectedOrderItem(1));
    byId("save-order-button").addEventListener("click", saveCustomOrder);
    byId("settings-button").addEventListener("click", () => openAction("Settings"));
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
