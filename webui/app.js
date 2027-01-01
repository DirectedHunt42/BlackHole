(() => {
  "use strict";

  const state = { initialized: false, locked: true, loading: false, pendingReset: false, hasMore: false, offset: 0, total: 0, icons: new Map(), revealTimers: new Map(), orderItems: [], selectedOrderIndex: -1 };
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
  }
  setTheme(document.documentElement.dataset.theme);

  function setLocked(locked) {
    state.locked = locked;
    byId("lock-screen").classList.toggle("is-hidden", !locked);
    byId("app-shell").classList.toggle("is-hidden", locked);
    if (locked) window.setTimeout(() => byId("master-password").focus(), 100);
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
    byId("master-password").value = "";
    if (entryDialog.open) entryDialog.close();
    const notesDialog = byId("notes-dialog");
    if (notesDialog.open) notesDialog.close();
    const orderDialog = byId("order-dialog");
    if (orderDialog.open) orderDialog.close();
    setLocked(true);
  }

  async function initialize() {
    if (state.initialized) return;
    state.initialized = true;
    try {
      const status = await apiCall("getStatus");
      setTheme(status.theme);
      byId("version-label").textContent = `v${status.version || ""}`;
      if (["default", "a-z", "z-a", "custom"].includes(status.orderMode)) sortSelect.value = status.orderMode;
      byId("edit-order-button").classList.toggle("is-hidden", sortSelect.value !== "custom");
      setLocked(status.locked);
      if (!status.locked) await refreshEntries(true);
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
      if (!window.confirm(`Delete \"${entry.title || "this entry"}\"?`)) return;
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

  function bindEvents() {
    byId("unlock-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("unlock-error").textContent = "";
      const button = event.currentTarget.querySelector("button[type=submit]");
      button.disabled = true;
      try {
        const result = await apiCall("unlock", byId("master-password").value);
        if (!result.ok) throw new Error(result.error || "Incorrect master password.");
        byId("master-password").value = "";
        setLocked(false);
        await refreshEntries(true);
      } catch (error) { byId("unlock-error").textContent = error.message; }
      finally { button.disabled = false; }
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
    byId("settings-button").addEventListener("click", () => apiCall("openAction", "Settings"));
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
      apiCall("openAction", button.dataset.action).catch((error) => toast(error.message, true));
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
    byId("icon-button").addEventListener("click", async () => {
      const id = entryForm.dataset.entryId;
      if (!id) return;
      try {
        const icon = await apiCall("chooseIcon", Number(id));
        if (state.locked) return;
        if (icon) {
          state.icons.set(Number(id), icon);
          toast("Icon converted and saved as PNG.");
          await refreshEntries(true);
        }
      } catch (error) { toast(error.message, true); }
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
  window.addEventListener("pywebviewready", initialize, { once: true });
  if (window.pywebview && window.pywebview.api) initialize();
})();
