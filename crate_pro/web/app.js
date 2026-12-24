/* Crate Pro Workbench Frontend — Zero innerHTML XSS sinks (strict createElement/textContent DOM). */

(function () {
  "use strict";

  const tokenMeta = document.querySelector('meta[name="crate-token"]');
  const SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") : "";

  let appState = null;
  const aiProposals = new Map();

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "class") {
          node.className = v;
        } else if (k === "text") {
          node.textContent = v;
        } else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2), v);
        } else if (v !== undefined && v !== null) {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (children) {
      for (const child of children) {
        if (typeof child === "string") {
          node.appendChild(document.createTextNode(child));
        } else if (child) {
          node.appendChild(child);
        }
      }
    }
    return node;
  }

  function showToast(message, isError) {
    const toast = document.getElementById("toast");
    toast.textContent = message;
    toast.classList.remove("hidden", "error");
    if (isError) toast.classList.add("error");
    window.setTimeout(() => toast.classList.add("hidden"), 4500);
  }

  async function apiGet(path) {
    const res = await fetch(path, { credentials: "same-origin" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Request failed");
    return data;
  }

  async function apiPost(path, payload) {
    const res = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Crate-Token": SESSION_TOKEN,
      },
      body: JSON.stringify(payload || {}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Request failed");
    return data;
  }

  function formatBytes(bytes) {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let val = bytes;
    let i = 0;
    while (val >= 1024 && i < units.length - 1) {
      val /= 1024;
      i += 1;
    }
    return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  function buildThumbNode(file) {
    if (file.xray && file.xray.thumb) {
      return el("img", {
        class: "thumb",
        src: `/thumbs/${encodeURIComponent(file.xray.thumb)}`,
        alt: file.name,
      });
    }
    const label = (file.ext || file.kind || "FILE").replace(".", "").toUpperCase().slice(0, 5);
    return el("div", { class: "thumb-placeholder", text: label });
  }

  function renderMetrics() {
    if (!appState) return;
    const files = appState.files || [];
    const groups = (appState.comparisons && appState.comparisons.total_groups) || 0;
    const unused = files.filter((f) => f.unused_score >= 40);
    const reclaim =
      (appState.comparisons.exact_duplicates || []).reduce((s, g) => s + (g.reclaim_bytes || 0), 0) +
      (appState.comparisons.near_duplicates || []).reduce((s, g) => s + (g.reclaim_bytes || 0), 0);

    document.getElementById("m-files").textContent = String(files.length);
    document.getElementById("m-groups").textContent = String(groups);
    document.getElementById("m-unused").textContent = String(unused.length);
    document.getElementById("m-reclaim").textContent = formatBytes(reclaim);
    document.getElementById("badge-compare").textContent = String(groups);
    document.getElementById("badge-unused").textContent = String(unused.length);

    const settings = appState.settings || {};
    const prov = settings.default_provider || "gemini";
    const configured = appState.vault && appState.vault[prov] && appState.vault[prov].configured;
    document.getElementById("provider-status").textContent =
      prov === "openai_compat" ? "Local Ollama" : configured ? `${prov} (BYOK)` : "Offline X-Ray";
    document.getElementById("shield-status").textContent = settings.sensitive_shield_enabled ? "Active" : "Off";
  }

  function renderPresets() {
    const box = document.getElementById("preset-list");
    box.replaceChildren();
    for (const p of (appState && appState.presets) || []) {
      box.appendChild(
        el("button", {
          class: "preset-btn",
          text: p.label,
          onclick: () => triggerScan(p.path),
        })
      );
    }
  }

  function renderXrayGrid() {
    const grid = document.getElementById("xray-grid");
    grid.replaceChildren();
    if (!appState || !appState.files || appState.files.length === 0) {
      grid.appendChild(el("p", { class: "muted", text: "Enter a folder path above and click Scan & X-Ray." }));
      return;
    }

    const q = document.getElementById("filter-search").value.trim().toLowerCase();
    const kind = document.getElementById("filter-kind").value;

    const filtered = appState.files.filter((f) => {
      if (kind !== "all" && f.kind !== kind) return false;
      if (!q) return true;
      const hay = `${f.name} ${(f.xray && f.xray.local_summary) || ""} ${(f.xray && f.xray.badge) || ""}`.toLowerCase();
      return hay.includes(q);
    });

    for (const f of filtered) {
      const proposal = aiProposals.get(f.path);
      const badges = [
        el("span", { class: "badge badge-accent", text: (f.xray && f.xray.badge) || f.kind }),
        el("span", { class: "badge mono", text: (f.xray && f.xray.size_human) || formatBytes(f.size_bytes) }),
        el("span", { class: "badge mono", text: f.mtime_iso }),
      ];
      if (f.is_sensitive) {
        badges.push(el("span", { class: "badge badge-amber", text: "Sensitive Shield" }));
      }
      if (f.unused_score >= 40) {
        badges.push(el("span", { class: "badge badge-danger", text: `Unused score ${f.unused_score}` }));
      }

      const summaryText = proposal
        ? proposal.plain_summary
        : (f.xray && f.xray.local_summary) || "Local X-Ray ready.";

      const cardChildren = [
        el("div", { class: "card-top" }, [
          buildThumbNode(f),
          el("div", {}, [
            el("div", { class: "file-name", text: f.name }),
            el("div", { class: "badge-row" }, badges),
          ]),
        ]),
        el("p", { class: "summary", text: summaryText }),
      ];

      if (proposal && proposal.proposed_filename) {
        cardChildren.push(
          el("div", {
            class: "rename-preview",
            text: `Suggested: ${proposal.proposed_filename} (${proposal.source})`,
          })
        );
      }

      const actions = [
        el("button", {
          class: "btn btn-secondary",
          text: proposal ? "Re-Explain (AI)" : "Explain & Suggest Name",
          onclick: () => explainFile(f.path),
        }),
      ];
      if (proposal && proposal.proposed_filename) {
        actions.push(
          el("button", {
            class: "btn btn-primary",
            text: "Apply Rename",
            onclick: () => applyRename(f.path, proposal.proposed_filename),
          })
        );
      }
      actions.push(
        el("button", {
          class: "btn btn-danger",
          text: "Recycle",
          onclick: () => trashFile(f.path, ""),
        })
      );

      cardChildren.push(el("div", { class: "card-actions" }, actions));
      grid.appendChild(el("article", { class: "card" }, cardChildren));
    }
  }

  function renderCompareView() {
    const box = document.getElementById("compare-groups");
    box.replaceChildren();
    if (!appState) return;
    const allGroups = [
      ...(appState.comparisons.exact_duplicates || []),
      ...(appState.comparisons.near_duplicates || []),
      ...(appState.comparisons.version_pairs || []),
    ];
    if (allGroups.length === 0) {
      box.appendChild(el("p", { class: "muted", text: "No duplicate, visually similar, or version-pair files detected." }));
      return;
    }

    for (const grp of allGroups) {
      const cols = grp.files.map((f) => {
        const isWinner = f.path === grp.recommended_keep;
        const itemActions = [];
        if (!isWinner) {
          itemActions.push(
            el("button", {
              class: "btn btn-danger",
              text: "Recycle Duplicate",
              onclick: () => trashFile(f.path, grp.recommended_keep),
            })
          );
        }
        return el("div", { class: `compare-item${isWinner ? " winner" : ""}` }, [
          el("div", { class: "card-top" }, [
            buildThumbNode(f),
            el("div", {}, [
              el("div", { class: "file-name", text: f.name }),
              el("div", { class: "badge-row" }, [
                el("span", {
                  class: `badge ${isWinner ? "badge-accent" : "badge-amber"}`,
                  text: isWinner ? "Recommended Keep" : "Candidate to Recycle",
                }),
                el("span", { class: "badge mono", text: formatBytes(f.size_bytes) }),
              ]),
            ]),
          ]),
          el("p", { class: "summary", text: (f.xray && f.xray.local_summary) || f.rel_path }),
          el("div", { class: "card-actions" }, itemActions),
        ]);
      });

      box.appendChild(
        el("section", { class: "card" }, [
          el("div", { class: "section-head" }, [
            el("div", {}, [
              el("strong", { text: grp.reason }),
              el("p", { class: "muted", text: `Reclaimable space: ${grp.reclaim_human}` }),
            ]),
          ]),
          el("div", { class: "compare-grid" }, cols),
        ])
      );
    }
  }

  function renderCleanupView() {
    const box = document.getElementById("cleanup-list");
    box.replaceChildren();
    if (!appState) return;
    const flagged = (appState.files || []).filter((f) => f.unused_score >= 40);
    if (flagged.length === 0) {
      box.appendChild(el("p", { class: "muted", text: "No unused clutter flagged in the active folder." }));
      return;
    }
    for (const f of flagged) {
      box.appendChild(
        el("article", { class: "card" }, [
          el("div", { class: "card-top" }, [
            buildThumbNode(f),
            el("div", {}, [
              el("div", { class: "file-name", text: f.name }),
              el("p", { class: "summary", text: (f.unused_reasons || []).join(" · ") }),
            ]),
          ]),
          el("div", { class: "card-actions" }, [
            el("button", {
              class: "btn btn-danger",
              text: "Move to Recycle Bin",
              onclick: () => trashFile(f.path, ""),
            }),
          ]),
        ])
      );
    }
  }

  async function renderHistoryView() {
    const box = document.getElementById("history-list");
    box.replaceChildren();
    try {
      const data = await apiGet("/api/history");
      const rows = data.history || [];
      if (rows.length === 0) {
        box.appendChild(el("p", { class: "muted", text: "No file actions recorded yet." }));
        return;
      }
      for (const tx of rows) {
        const actions = [];
        if (!tx.undone && tx.action !== "recycle_bin") {
          actions.push(
            el("button", {
              class: "btn btn-secondary",
              text: "1-Click Undo",
              onclick: () => undoTx(tx.id),
            })
          );
        }
        box.appendChild(
          el("article", { class: "card" }, [
            el("div", { class: "section-head" }, [
              el("div", {}, [
                el("strong", { text: `#${tx.id} · ${tx.action.toUpperCase()} ${tx.undone ? "(UNDONE)" : ""}` }),
                el("p", { class: "summary", text: tx.note || `${tx.src_path} -> ${tx.dst_path || ""}` }),
                el("p", { class: "muted mono", text: tx.created_at }),
              ]),
              el("div", {}, actions),
            ]),
          ])
        );
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function triggerScan(folderPath) {
    document.getElementById("input-folder").value = folderPath;
    try {
      appState = await apiPost("/api/scan", { path: folderPath, recursive: true });
      renderAll();
      showToast(`Scanned ${appState.files.length} files in ${appState.root}`, false);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function explainFile(filePath) {
    try {
      const res = await apiPost("/api/ai/explain", { path: filePath });
      aiProposals.set(filePath, res);
      renderXrayGrid();
      showToast(res.cached ? "Loaded plain-English X-Ray from SHA-256 cache (0 tokens)" : `Explained via ${res.source}`, false);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function applyRename(filePath, newName) {
    try {
      const res = await apiPost("/api/execute/rename", { path: filePath, new_name: newName });
      showToast(`Renamed successfully (Undo #${res.tx_id})`, false);
      if (appState && appState.root) await triggerScan(appState.root);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function trashFile(filePath, survivorPath) {
    try {
      const res = await apiPost("/api/execute/trash", { path: filePath, survivor_path: survivorPath });
      showToast(`Moved safely via ${res.action} (Log #${res.tx_id})`, false);
      if (appState && appState.root) await triggerScan(appState.root);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function undoTx(txId) {
    try {
      const res = await apiPost("/api/undo", { tx_id: txId });
      showToast(`Restored: ${res.restored_path}`, false);
      if (appState && appState.root) await triggerScan(appState.root);
      await renderHistoryView();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderVaultStatus() {
    if (!appState) return;
    const box = document.getElementById("vault-status-box");
    const lines = Object.entries(appState.vault || {}).map(
      ([k, v]) => `${k}: ${v.configured ? v.masked : "not set"} (${v.backend})`
    );
    box.textContent = lines.join(" | ");
  }

  function renderAll() {
    renderMetrics();
    renderPresets();
    renderXrayGrid();
    renderCompareView();
    renderCleanupView();
    renderVaultStatus();
  }

  // Event wiring
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      const target = btn.getAttribute("data-view");
      document.getElementById(`view-${target}`).classList.add("active");
      if (target === "history") renderHistoryView();
    });
  });

  document.getElementById("scan-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const val = document.getElementById("input-folder").value.trim();
    if (val) triggerScan(val);
  });

  document.getElementById("filter-search").addEventListener("input", renderXrayGrid);
  document.getElementById("filter-kind").addEventListener("change", renderXrayGrid);
  document.getElementById("btn-refresh-history").addEventListener("click", renderHistoryView);

  const modal = document.getElementById("modal-vault");
  document.getElementById("btn-open-vault").addEventListener("click", () => {
    renderVaultStatus();
    modal.classList.remove("hidden");
  });
  document.getElementById("btn-close-vault").addEventListener("click", () => modal.classList.add("hidden"));

  document.getElementById("sel-provider").addEventListener("change", (e) => {
    const prov = e.target.value;
    if (appState && appState.providers && appState.providers[prov]) {
      document.getElementById("inp-model").value = appState.providers[prov].default_model;
    }
  });

  document.getElementById("vault-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const prov = document.getElementById("sel-provider").value;
    const model = document.getElementById("inp-model").value.trim();
    const key = document.getElementById("inp-apikey").value.trim();
    const shield = document.getElementById("chk-shield").checked;
    try {
      if (key) {
        await apiPost("/api/vault/save", { provider: prov, api_key: key });
      }
      await apiPost("/api/settings", {
        default_provider: prov,
        default_model: model,
        sensitive_shield_enabled: shield,
      });
      document.getElementById("inp-apikey").value = "";
      appState = await apiGet("/api/state");
      renderAll();
      modal.classList.add("hidden");
      showToast("BYOK settings & encrypted vault updated", false);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Initial load
  apiGet("/api/state")
    .then((data) => {
      appState = data;
      if (data.root) document.getElementById("input-folder").value = data.root;
      renderAll();
    })
    .catch((err) => showToast(err.message, true));
})();
