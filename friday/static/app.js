"use strict";

/* Friday Single-Page Dashboard
 * Security rule: ALL untrusted/alert data is rendered strictly via textContent.
 * innerHTML / outerHTML / insertAdjacentHTML are intentionally never used.
 */

(function () {
  const state = {
    user: null,
    csrfToken: "",
    activeTab: "all",
    selectedIp: null,
    overview: null,
    ips: [],
    activeDatasetId: null,
    lastTrainingFeedback: null,
    refreshTimer: null,
  };

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null) continue;
        if (k === "className") {
          node.className = v;
        } else if (k === "text") {
          node.textContent = String(v);
        } else if (k === "dataset") {
          for (const [dk, dv] of Object.entries(v)) {
            node.dataset[dk] = String(dv);
          }
        } else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (children) {
      const list = Array.isArray(children) ? children : [children];
      for (const child of list) {
        if (child === null || child === undefined) continue;
        if (typeof child === "string" || typeof child === "number") {
          node.appendChild(document.createTextNode(String(child)));
        } else {
          node.appendChild(child);
        }
      }
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function toast(message, kind) {
    const container = document.getElementById("toast-container");
    const cls = kind === "error" ? "toast toast-error" : kind === "ok" ? "toast toast-ok" : "toast";
    const item = el("div", { className: cls, text: message });
    container.appendChild(item);
    window.setTimeout(() => item.remove(), 4200);
  }

  function formatTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso);
      return d.toLocaleString();
    } catch (_e) {
      return String(iso);
    }
  }

  function formatPct(value) {
    if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
    return (Number(value) * 100).toFixed(1) + "%";
  }

  async function api(path, options) {
    const opts = Object.assign({ method: "GET", headers: {} }, options || {});
    opts.headers = Object.assign({}, opts.headers);
    if (opts.body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    if (opts.method !== "GET" && opts.method !== "HEAD" && state.csrfToken) {
      opts.headers["X-CSRF-Token"] = state.csrfToken;
    }
    opts.credentials = "same-origin";

    const res = await fetch(path, opts);
    let data = {};
    try {
      data = await res.json();
    } catch (_e) {
      data = {};
    }
    if (res.status === 401 && path !== "/api/auth/login") {
      showLogin();
      throw new Error(data.detail || "Session expired. Please sign in again.");
    }
    if (!res.ok) {
      throw new Error(data.detail || "Request failed (" + res.status + ")");
    }
    return data;
  }

  function showLogin() {
    state.user = null;
    state.csrfToken = "";
    if (state.refreshTimer) {
      window.clearInterval(state.refreshTimer);
      state.refreshTimer = null;
    }
    document.getElementById("login-view").classList.remove("hidden");
    document.getElementById("app-view").classList.add("hidden");
  }

  function showApp() {
    document.getElementById("login-view").classList.add("hidden");
    document.getElementById("app-view").classList.remove("hidden");
    document.getElementById("user-badge").textContent =
      state.user.username + " (" + state.user.role + ")";
    const adminBtn = document.getElementById("tab-admin-btn");
    if (state.user.role === "admin") {
      adminBtn.classList.remove("hidden");
    } else {
      adminBtn.classList.add("hidden");
    }
    if (state.refreshTimer) window.clearInterval(state.refreshTimer);
    state.refreshTimer = window.setInterval(() => {
      if (state.user && ["all", "new", "needs_review", "blocked", "tickets"].includes(state.activeTab)) {
        refreshOverviewAndCurrentTab(true);
      }
    }, 10000);
  }

  function renderPills(ov) {
    const row = document.getElementById("status-pills");
    clear(row);
    if (!ov) return;

    row.appendChild(
      el("span", {
        className: ov.dry_run ? "pill pill-warn" : "pill pill-ok",
        text: ov.dry_run ? "Dry-Run" : "Live UFW",
      })
    );
    if (ov.kill_switch) {
      row.appendChild(el("span", { className: "pill pill-danger", text: "Kill Switch ON" }));
    } else if (ov.auto_block_active) {
      row.appendChild(el("span", { className: "pill pill-ok", text: "Auto-Block Active" }));
    } else if (ov.training_blocks === 0) {
      row.appendChild(el("span", { className: "pill pill-info", text: "Waiting for 1st Block" }));
    } else {
      row.appendChild(el("span", { className: "pill pill-warn", text: "Auto-Block Paused" }));
    }
    row.appendChild(
      el("span", {
        className: "pill",
        text: "Model: " + ov.training_blocks + " block / " + ov.training_allows + " allow",
      })
    );

    const warnBanner = document.getElementById("warning-banner");
    if (ov.breaker_tripped) {
      warnBanner.textContent =
        "Safety breaker active: " +
        ov.auto_blocks_last_hour +
        " auto-blocks happened in the last hour. Auto-blocking is paused for review.";
      warnBanner.classList.remove("hidden");
    } else if (ov.kill_switch) {
      warnBanner.textContent =
        "Kill switch is ON. Automatic blocking is stopped until an admin disables it.";
      warnBanner.classList.remove("hidden");
    } else {
      warnBanner.classList.add("hidden");
    }

    document.getElementById("count-all").textContent = String(ov.counts.all || 0);
    document.getElementById("count-new").textContent = String(ov.counts.new || 0);
    document.getElementById("count-needs_review").textContent = String(ov.counts.needs_review || 0);
    document.getElementById("count-blocked").textContent = String(ov.counts.blocked || 0);
    document.getElementById("count-tickets").textContent = String(ov.open_tickets || 0);
  }

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    const triage = document.getElementById("triage-view");
    const tickets = document.getElementById("tickets-view");
    const train = document.getElementById("train-view");
    const admin = document.getElementById("admin-view");

    triage.classList.toggle("hidden", !["all", "new", "needs_review", "blocked"].includes(tab));
    tickets.classList.toggle("hidden", tab !== "tickets");
    train.classList.toggle("hidden", tab !== "train");
    admin.classList.toggle("hidden", tab !== "admin");

    refreshOverviewAndCurrentTab(false);
  }

  async function refreshOverviewAndCurrentTab(silent) {
    try {
      const ov = await api("/api/overview");
      state.overview = ov;
      renderPills(ov);
    } catch (err) {
      if (!silent) toast(err.message, "error");
      return;
    }
    if (["all", "new", "needs_review", "blocked"].includes(state.activeTab)) {
      await loadIpList(silent);
    } else if (state.activeTab === "tickets") {
      await loadTickets();
    } else if (state.activeTab === "train") {
      await loadDatasetsView();
    } else if (state.activeTab === "admin" && state.user && state.user.role === "admin") {
      await loadAdminView();
    }
  }

  async function loadIpList(silent) {
    const search = document.getElementById("ip-search").value.trim();
    const qs = new URLSearchParams({ status: state.activeTab });
    if (search) qs.set("search", search);
    try {
      const data = await api("/api/ips?" + qs.toString());
      state.ips = data.items || [];
      renderIpList();
      if (state.selectedIp && !state.ips.some((x) => x.src_ip === state.selectedIp)) {
        state.selectedIp = state.ips.length ? state.ips[0].src_ip : null;
      } else if (!state.selectedIp && state.ips.length) {
        state.selectedIp = state.ips[0].src_ip;
      }
      if (state.selectedIp && !silent) {
        await loadIpDetail(state.selectedIp);
      } else if (!state.selectedIp) {
        const pane = document.getElementById("ip-detail-pane");
        clear(pane);
        pane.appendChild(
          el("div", { className: "empty-state" }, [
            el("h2", { text: "No matching IPs" }),
            el("p", {
              text: "No IPs are in this tab yet. Open the Train tab to load collected Wazuh logs from datasets/, or wait for live alerts.",
            }),
          ])
        );
      }
    } catch (err) {
      if (!silent) toast(err.message, "error");
    }
  }

  function renderIpList() {
    const list = document.getElementById("ip-list");
    clear(list);
    if (!state.ips.length) {
      list.appendChild(el("div", { className: "empty-state", text: "No IPs here yet." }));
      return;
    }
    for (const item of state.ips) {
      const activeTags = (item.features || [])
        .filter((f) => f.count > 0)
        .slice(0, 2)
        .map((f) => f.label + " (" + f.count + ")")
        .join(" · ");
      const metaParts = [item.alert_count + " alert(s)"];
      if (item.similarity !== null && item.similarity !== undefined) {
        metaParts.push("sim " + formatPct(item.similarity));
      }
      if (activeTags) metaParts.push(activeTags);

      const row = el(
        "button",
        {
          className: "ip-row" + (item.src_ip === state.selectedIp ? " selected" : ""),
          type: "button",
          onClick: () => {
            state.selectedIp = item.src_ip;
            renderIpList();
            loadIpDetail(item.src_ip);
          },
        },
        [
          el("div", { className: "ip-row-top" }, [
            el("span", { className: "ip-addr", text: item.src_ip }),
            el("span", { className: "badge badge-" + item.status, text: item.status.replace("_", " ") }),
          ]),
          el("div", { className: "ip-meta", text: metaParts.join(" · ") }),
        ]
      );
      list.appendChild(row);
    }
  }

  function buildProfileGrid(features) {
    const grid = el("div", { className: "profile-grid" });
    for (const f of features || []) {
      const pct = Math.min(100, Math.round((Number(f.value) || 0) * 100));
      const fill = el("div", {
        className: f.count >= f.min_count ? "bar-fill bar-fill-active" : "bar-fill",
      });
      fill.style.width = pct + "%";
      grid.appendChild(
        el("div", { className: "feature-bar-item" }, [
          el("div", { className: "feature-bar-label" }, [
            el("span", { text: f.label }),
            el("span", { text: f.count + " / " + f.cap + " (" + pct + "%)" }),
          ]),
          el("div", { className: "bar-track" }, fill),
        ])
      );
    }
    return grid;
  }

  function buildAlertsList(alerts) {
    const wrap = el("div", { className: "section-block" }, [
      el("h3", { text: "Alerts (" + (alerts ? alerts.length : 0) + ")" }),
    ]);
    if (!alerts || !alerts.length) {
      wrap.appendChild(el("p", { className: "muted", text: "No alerts recorded for this IP." }));
      return wrap;
    }
    for (const a of alerts) {
      const tags = (a.features || []).join(", ");
      wrap.appendChild(
        el("div", { className: "alert-item" }, [
          el("div", { className: "alert-item-head" }, [
            el("span", {
              text:
                "Rule " +
                (a.rule_id || "?") +
                " · Level " +
                a.rule_level +
                (tags ? " · " + tags : ""),
            }),
            el("span", { text: formatTime(a.timestamp) }),
          ]),
          el("div", { className: "alert-desc", text: a.rule_description || "Wazuh alert" }),
          a.full_log ? el("pre", { className: "alert-raw", text: a.full_log }) : null,
        ])
      );
    }
    return wrap;
  }

  async function loadIpDetail(srcIp) {
    const pane = document.getElementById("ip-detail-pane");
    try {
      const detail = await api("/api/ips/" + encodeURIComponent(srcIp));
      renderIpDetail(pane, detail);
    } catch (err) {
      clear(pane);
      pane.appendChild(el("div", { className: "alert-banner alert-danger", text: err.message }));
    }
  }

  function renderIpDetail(pane, detail) {
    clear(pane);
    const reasonClass =
      detail.status === "blocked"
        ? "reason-box reason-danger"
        : detail.status === "needs_review"
        ? "reason-box reason-warn"
        : detail.status === "allowed"
        ? "reason-box reason-ok"
        : "reason-box";

    const noteInput = el("input", {
      className: "note-input",
      type: "text",
      placeholder: "Optional analyst note...",
      maxlength: "500",
    });

    const buttons = [];
    if (detail.status === "blocked") {
      buttons.push(
        el("button", {
          className: "btn btn-success",
          type: "button",
          text: "Unblock (Allow)",
          onClick: async () => {
            try {
              const res = await api("/api/ips/" + encodeURIComponent(detail.src_ip) + "/unblock", {
                method: "POST",
                body: { note: noteInput.value.trim() },
              });
              toast(res.firewall_message || "Unblocked " + detail.src_ip, "ok");
              await refreshOverviewAndCurrentTab(false);
              await loadIpDetail(detail.src_ip);
            } catch (err) {
              toast(err.message, "error");
            }
          },
        })
      );
    } else {
      buttons.push(
        el("button", {
          className: "btn btn-danger",
          type: "button",
          disabled: detail.is_protected ? "disabled" : null,
          text: detail.is_protected ? "Protected IP" : "Block",
          onClick: async () => {
            try {
              const res = await api("/api/ips/" + encodeURIComponent(detail.src_ip) + "/block", {
                method: "POST",
                body: { note: noteInput.value.trim() },
              });
              toast(res.firewall_message || "Blocked " + detail.src_ip, "ok");
              await refreshOverviewAndCurrentTab(false);
              await loadIpDetail(detail.src_ip);
            } catch (err) {
              toast(err.message, "error");
            }
          },
        })
      );
      buttons.push(
        el("button", {
          className: "btn btn-success",
          type: "button",
          text: "Allow",
          onClick: async () => {
            try {
              await api("/api/ips/" + encodeURIComponent(detail.src_ip) + "/allow", {
                method: "POST",
                body: { note: noteInput.value.trim() },
              });
              toast("Allowed " + detail.src_ip + " and updated model.", "ok");
              await refreshOverviewAndCurrentTab(false);
              await loadIpDetail(detail.src_ip);
            } catch (err) {
              toast(err.message, "error");
            }
          },
        })
      );
    }

    pane.appendChild(
      el("div", { className: "detail-header" }, [
        el("div", null, [
          el("h2", { className: "detail-ip", text: detail.src_ip }),
          el("p", {
            className: "muted",
            text:
              detail.alert_count +
              " total alert(s) · Last seen " +
              formatTime(detail.last_alert_at) +
              (detail.is_protected ? " · Protected: " + detail.protected_reason : ""),
          }),
        ]),
        el("span", {
          className: "badge badge-" + detail.status,
          text: detail.status.replace("_", " "),
        }),
      ])
    );

    pane.appendChild(el("div", { className: reasonClass, text: detail.reason || "New IP." }));
    pane.appendChild(el("div", { className: "actions-bar" }, buttons.concat([noteInput])));

    pane.appendChild(
      el("div", { className: "section-block" }, [
        el("h3", { text: "Behaviour Profile (Rolling Window)" }),
        buildProfileGrid(detail.features),
      ])
    );

    if (detail.match_neighbors && detail.match_neighbors.length) {
      const tbody = el("tbody");
      for (const n of detail.match_neighbors) {
        tbody.appendChild(
          el("tr", null, [
            el("td", { className: "ip-addr", text: n.src_ip }),
            el("td", null, el("span", { className: "badge badge-" + n.decision, text: n.decision })),
            el("td", { text: formatPct(n.similarity) }),
          ])
        );
      }
      pane.appendChild(
        el("div", { className: "section-block" }, [
          el("h3", { text: "Closest Trained Decisions (k-NN)" }),
          el("div", { className: "table-wrap" }, [
            el("table", { className: "data-table" }, [
              el("thead", null, el("tr", null, [el("th", { text: "IP" }), el("th", { text: "Decision" }), el("th", { text: "Similarity" })])),
              tbody,
            ]),
          ]),
        ])
      );
    }

    pane.appendChild(buildAlertsList(detail.alerts));
  }

  /* Tickets */
  async function loadTickets() {
    const status = document.getElementById("ticket-filter").value;
    const container = document.getElementById("tickets-list");
    clear(container);
    try {
      const data = await api("/api/tickets?status=" + encodeURIComponent(status));
      const items = data.items || [];
      if (!items.length) {
        container.appendChild(el("div", { className: "empty-state card", text: "No tickets matching this filter." }));
        return;
      }
      for (const t of items) {
        const actions = [];
        if (t.status === "open") {
          actions.push(
            el("button", {
              className: "btn btn-danger btn-sm",
              type: "button",
              text: "Keep Block (Confirm)",
              onClick: async () => {
                try {
                  await api("/api/tickets/" + t.id + "/confirm", { method: "POST" });
                  toast("Confirmed auto-block for " + t.src_ip + ". Added to training data.", "ok");
                  await refreshOverviewAndCurrentTab(false);
                } catch (err) {
                  toast(err.message, "error");
                }
              },
            })
          );
          actions.push(
            el("button", {
              className: "btn btn-success btn-sm",
              type: "button",
              text: "Unblock (Allow)",
              onClick: async () => {
                try {
                  await api("/api/ips/" + encodeURIComponent(t.src_ip) + "/unblock", {
                    method: "POST",
                    body: { note: "Unblocked from ticket #" + t.id },
                  });
                  toast("Unblocked " + t.src_ip + " and saved as Allow.", "ok");
                  await refreshOverviewAndCurrentTab(false);
                } catch (err) {
                  toast(err.message, "error");
                }
              },
            })
          );
        }
        container.appendChild(
          el("div", { className: "card" }, [
            el("div", { className: "detail-header" }, [
              el("div", null, [
                el("strong", { className: "ip-addr", text: t.src_ip }),
                el("span", {
                  className: "muted",
                  text:
                    "  · Matched " +
                    (t.matched_ip || "—") +
                    " (" +
                    formatPct(t.similarity) +
                    ") · " +
                    t.alert_count +
                    " alert(s) · " +
                    formatTime(t.created_at),
                }),
              ]),
              el("span", { className: "badge badge-" + t.status, text: t.status }),
            ]),
            el("p", { text: t.reason }),
            actions.length ? el("div", { className: "actions-bar" }, actions) : null,
          ])
        );
      }
    } catch (err) {
      toast(err.message, "error");
    }
  }

  /* Train / Dataset Replay */
  async function loadDatasetsView() {
    try {
      const data = await api("/api/datasets/files");
      const sel = document.getElementById("dataset-file-select");
      const prev = sel.value;
      clear(sel);
      if (!(data.files || []).length) {
        sel.appendChild(el("option", { value: "", text: "No log files in datasets/ yet" }));
      } else {
        sel.appendChild(el("option", { value: "", text: "Select a file in datasets/..." }));
        for (const f of data.files) {
          sel.appendChild(
            el("option", {
              value: f.filename,
              text: f.filename + " (" + Math.max(1, Math.round(f.size_bytes / 1024)) + " KB)",
            })
          );
        }
      }
      if (prev) sel.value = prev;

      const importedRow = document.getElementById("imported-datasets-row");
      clear(importedRow);
      const imported = data.imported || [];
      if (imported.length) {
        importedRow.classList.remove("hidden");
        importedRow.appendChild(el("span", { className: "muted", text: "Loaded queues:" }));
        for (const ds of imported) {
          importedRow.appendChild(
            el("button", {
              className:
                state.activeDatasetId === ds.id ? "btn btn-primary btn-xs" : "btn btn-ghost btn-xs",
              type: "button",
              text: ds.filename + " (" + ds.queue_done + "/" + ds.queue_total + ")",
              onClick: () => loadDatasetQueue(ds.id),
            })
          );
        }
        if (!state.activeDatasetId) {
          state.activeDatasetId = imported[0].id;
        }
      } else {
        importedRow.classList.add("hidden");
      }

      if (state.activeDatasetId) {
        await loadDatasetQueue(state.activeDatasetId);
      } else {
        document.getElementById("train-workspace").classList.add("hidden");
        document.getElementById("train-empty").classList.remove("hidden");
      }
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function loadDatasetQueue(datasetId) {
    state.activeDatasetId = datasetId;
    try {
      const data = await api("/api/datasets/" + datasetId + "/queue");
      renderDatasetQueue(data);
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderDatasetQueue(data) {
    document.getElementById("train-workspace").classList.remove("hidden");
    document.getElementById("train-empty").classList.add("hidden");

    const p = data.progress;
    const pct = p.total ? Math.round((p.done / p.total) * 100) : 0;
    document.getElementById("train-progress-fill").style.width = pct + "%";
    document.getElementById("train-progress-text").textContent =
      p.done +
      " / " +
      p.total +
      " reviewed · " +
      p.blocked +
      " blocked · " +
      p.allowed +
      " allowed · " +
      p.skipped +
      " skipped";

    const qList = document.getElementById("train-queue-list");
    clear(qList);
    const currentIp = data.current_item ? data.current_item.src_ip : null;
    for (const q of data.queue) {
      qList.appendChild(
        el("div", {
          className: q.src_ip === currentIp ? "queue-item queue-item-current" : "queue-item",
        }, [
          el("span", { className: "ip-addr", text: "#" + q.position + " " + q.src_ip }),
          el("span", { className: "badge badge-" + q.status, text: q.status }),
        ])
      );
    }

    const detailPane = document.getElementById("train-detail-pane");
    clear(detailPane);

    if (state.lastTrainingFeedback) {
      const fb = state.lastTrainingFeedback;
      detailPane.appendChild(
        el("div", { className: "learning-feedback" }, [
          el("strong", { text: "Last click (" + fb.ip + " → " + fb.action.toUpperCase() + "): " }),
          el("span", { text: fb.summary }),
        ])
      );
    }

    const cur = data.current_detail;
    if (!cur) {
      detailPane.appendChild(
        el("div", { className: "card empty-state" }, [
          el("h2", { text: "All IPs in this dataset have been reviewed!" }),
          el("p", {
            text: "Friday has updated its k-NN model with every Block and Allow click. Load another dataset from datasets/ or return to the live tabs.",
          }),
        ])
      );
      return;
    }

    const pred = cur.prediction || {};
    const predText = pred.predicted_label
      ? "Friday predicts: " +
        pred.predicted_label.toUpperCase() +
        " (" +
        formatPct(pred.similarity) +
        " similar to " +
        pred.matched_ip +
        "). " +
        pred.reason
      : "Friday prediction: " + (pred.reason || "No prediction yet.");

    const noteInput = el("input", {
      className: "note-input",
      type: "text",
      placeholder: "Optional note for this decision...",
      maxlength: "500",
    });

    async function sendTrainingAction(action) {
      const applyFw = document.getElementById("train-apply-fw").checked;
      try {
        const res = await api("/api/datasets/" + data.dataset.id + "/decide", {
          method: "POST",
          body: {
            src_ip: cur.src_ip,
            action: action,
            apply_firewall: applyFw,
            note: noteInput.value.trim(),
          },
        });
        const before = res.prediction_before || {};
        let summary = "";
        if (action === "skip") {
          summary = "Skipped for now.";
        } else if (before.predicted_label) {
          summary =
            before.predicted_label === action
              ? "Matched Friday's prediction (" +
                before.predicted_label +
                " at " +
                formatPct(before.similarity) +
                "). Model reinforced."
              : "You corrected Friday (predicted " +
                before.predicted_label +
                ", you chose " +
                action +
                "). Model updated immediately.";
        } else {
          summary = "Model learned this new pattern (" + action + ").";
        }
        state.lastTrainingFeedback = { ip: cur.src_ip, action: action, summary: summary };
        const ov = await api("/api/overview");
        state.overview = ov;
        renderPills(ov);
        renderDatasetQueue(res.state);
      } catch (err) {
        toast(err.message, "error");
      }
    }

    const card = el("div", { className: "card" }, [
      el("div", { className: "detail-header" }, [
        el("div", null, [
          el("h2", { className: "detail-ip", text: cur.src_ip }),
          el("p", {
            className: "muted",
            text:
              cur.alerts.length +
              " alert(s) in " +
              data.dataset.filename +
              (cur.is_protected ? " · Protected: " + cur.protected_reason : ""),
          }),
        ]),
        el("span", {
          className: "badge badge-new",
          text: "Item " + (data.progress.done + 1) + " of " + data.progress.total,
        }),
      ]),
      el("div", {
        className:
          pred.predicted_label === "block"
            ? "reason-box reason-warn"
            : pred.predicted_label === "allow"
            ? "reason-box reason-ok"
            : "reason-box",
        text: predText,
      }),
      el("div", { className: "train-actions" }, [
        el("button", {
          className: "btn btn-danger",
          type: "button",
          disabled: cur.is_protected ? "disabled" : null,
          text: cur.is_protected ? "Protected IP" : "Block (Train Model)",
          onClick: () => sendTrainingAction("block"),
        }),
        el("button", {
          className: "btn btn-success",
          type: "button",
          text: "Allow (Train Model)",
          onClick: () => sendTrainingAction("allow"),
        }),
        el("button", {
          className: "btn btn-ghost",
          type: "button",
          text: "Skip",
          onClick: () => sendTrainingAction("skip"),
        }),
        noteInput,
      ]),
      el("div", { className: "section-block" }, [
        el("h3", { text: "Behaviour Profile" }),
        buildProfileGrid(cur.features),
      ]),
      buildAlertsList(cur.alerts),
    ]);

    detailPane.appendChild(card);
  }

  /* Admin */
  async function loadAdminView() {
    try {
      const [settingsRes, protRes, usersRes, auditRes] = await Promise.all([
        api("/api/admin/settings"),
        api("/api/admin/protected-ips"),
        api("/api/admin/users"),
        api("/api/admin/audit-log?limit=150"),
      ]);
      const s = settingsRes.settings;
      document.getElementById("set-kill-switch").checked = Boolean(s.kill_switch);
      document.getElementById("set-dry-run").checked = Boolean(s.dry_run);
      document.getElementById("set-auto-block").checked = Boolean(s.auto_block_enabled);
      document.getElementById("set-req-min").checked = Boolean(s.require_feature_min_counts);
      document.getElementById("set-window").value = s.window_minutes;
      document.getElementById("set-k").value = s.k;
      document.getElementById("set-auto-thr").value = s.auto_block_threshold;
      document.getElementById("set-rev-thr").value = s.needs_review_threshold;
      document.getElementById("set-min-events").value = s.min_total_events;
      document.getElementById("set-max-auto").value = s.max_auto_blocks_per_hour;

      const protList = document.getElementById("protected-list");
      clear(protList);
      for (const p of protRes.items || []) {
        protList.appendChild(
          el("div", { className: "mini-row" }, [
            el("span", null, [
              el("strong", { className: "ip-addr", text: p.entry }),
              el("span", { className: "muted", text: " · " + (p.note || p.source) }),
            ]),
            p.source !== "system"
              ? el("button", {
                  className: "btn btn-ghost btn-xs",
                  type: "button",
                  text: "Remove",
                  onClick: async () => {
                    try {
                      await api("/api/admin/protected-ips/" + p.id, { method: "DELETE" });
                      toast("Removed " + p.entry, "ok");
                      await loadAdminView();
                    } catch (err) {
                      toast(err.message, "error");
                    }
                  },
                })
              : el("span", { className: "pill", text: "locked" }),
          ])
        );
      }

      const usersList = document.getElementById("users-list");
      clear(usersList);
      for (const u of usersRes.items || []) {
        usersList.appendChild(
          el("div", { className: "mini-row" }, [
            el("span", null, [
              el("strong", { text: u.username }),
              el("span", {
                className: "muted",
                text: " · " + u.role + (u.disabled ? " (disabled)" : ""),
              }),
            ]),
            el("button", {
              className: "btn btn-ghost btn-xs",
              type: "button",
              text: u.disabled ? "Enable" : "Disable",
              onClick: async () => {
                try {
                  await api("/api/admin/users/" + u.id, {
                    method: "PUT",
                    body: { disabled: !u.disabled },
                  });
                  await loadAdminView();
                } catch (err) {
                  toast(err.message, "error");
                }
              },
            }),
          ])
        );
      }

      const tbody = document.getElementById("audit-tbody");
      clear(tbody);
      for (const row of auditRes.items || []) {
        tbody.appendChild(
          el("tr", null, [
            el("td", { text: formatTime(row.created_at) }),
            el("td", { text: row.event_type }),
            el("td", { text: row.actor_username }),
            el("td", { text: row.target }),
            el("td", { text: row.remote_ip || "—" }),
            el("td", { className: "muted", text: JSON.stringify(row.details || {}) }),
          ])
        );
      }
    } catch (err) {
      toast(err.message, "error");
    }
  }

  /* Event Bindings */
  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errBox = document.getElementById("login-error");
    errBox.classList.add("hidden");
    const username = document.getElementById("login-username").value.trim();
    const password = document.getElementById("login-password").value;
    try {
      const data = await api("/api/auth/login", {
        method: "POST",
        body: { username: username, password: password },
      });
      state.user = data.user;
      state.csrfToken = data.csrf_token;
      document.getElementById("login-password").value = "";
      showApp();
      switchTab("all");
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    }
  });

  document.getElementById("btn-logout").addEventListener("click", async () => {
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch (_e) {
      /* ignore */
    }
    showLogin();
  });

  document.getElementById("btn-poll-now").addEventListener("click", async () => {
    try {
      const res = await api("/api/alerts/poll", { method: "POST" });
      toast(
        "Polled live alerts: " +
          res.inserted +
          " new, " +
          res.duplicates +
          " duplicates, " +
          res.skipped +
          " skipped.",
        "ok"
      );
      await refreshOverviewAndCurrentTab(false);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  let searchTimer = null;
  document.getElementById("ip-search").addEventListener("input", () => {
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => loadIpList(false), 180);
  });

  document.getElementById("ticket-filter").addEventListener("change", loadTickets);

  document.getElementById("btn-refresh-datasets").addEventListener("click", loadDatasetsView);

  document.getElementById("btn-upload-dataset").addEventListener("click", () => {
    document.getElementById("dataset-upload-input").click();
  });

  document.getElementById("dataset-upload-input").addEventListener("change", async (e) => {
    const input = e.target;
    const file = input.files && input.files[0];
    if (!file) return;
    try {
      const res = await fetch(
        "/api/datasets/upload?filename=" + encodeURIComponent(file.name),
        {
          method: "POST",
          headers: {
            "Content-Type": "application/octet-stream",
            "X-CSRF-Token": state.csrfToken,
          },
          credentials: "same-origin",
          body: file,
        }
      );
      let data = {};
      try {
        data = await res.json();
      } catch (_err) {
        data = {};
      }
      if (!res.ok) {
        throw new Error(data.detail || "Upload failed (" + res.status + ")");
      }
      toast("Uploaded " + data.filename + ". Click Load Dataset to start training.", "ok");
      await loadDatasetsView();
      document.getElementById("dataset-file-select").value = data.filename;
    } catch (err) {
      toast(err.message, "error");
    } finally {
      input.value = "";
    }
  });

  document.getElementById("btn-import-dataset").addEventListener("click", async () => {
    const filename = document.getElementById("dataset-file-select").value;
    if (!filename) {
      toast("Select a file from datasets/ first.", "error");
      return;
    }
    try {
      const res = await api("/api/datasets/import", {
        method: "POST",
        body: { filename: filename },
      });
      state.activeDatasetId = res.dataset.id;
      state.lastTrainingFeedback = null;
      toast(
        "Loaded " +
          res.dataset.filename +
          ": " +
          res.dataset.alert_count +
          " new alert(s), " +
          res.dataset.unique_ip_count +
          " IP(s).",
        "ok"
      );
      await loadDatasetsView();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("btn-reset-queue").addEventListener("click", async () => {
    if (!state.activeDatasetId) return;
    try {
      const res = await api("/api/datasets/" + state.activeDatasetId + "/reset", {
        method: "POST",
      });
      state.lastTrainingFeedback = null;
      renderDatasetQueue(res);
      toast("Queue reset to pending.", "ok");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/admin/settings", {
        method: "PUT",
        body: {
          kill_switch: document.getElementById("set-kill-switch").checked,
          dry_run: document.getElementById("set-dry-run").checked,
          auto_block_enabled: document.getElementById("set-auto-block").checked,
          require_feature_min_counts: document.getElementById("set-req-min").checked,
          window_minutes: Number(document.getElementById("set-window").value),
          k: Number(document.getElementById("set-k").value),
          auto_block_threshold: Number(document.getElementById("set-auto-thr").value),
          needs_review_threshold: Number(document.getElementById("set-rev-thr").value),
          min_total_events: Number(document.getElementById("set-min-events").value),
          max_auto_blocks_per_hour: Number(document.getElementById("set-max-auto").value),
        },
      });
      renderPills(res.stats);
      toast("Settings saved.", "ok");
      await loadAdminView();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("protected-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/admin/protected-ips", {
        method: "POST",
        body: {
          entry: document.getElementById("prot-entry").value.trim(),
          note: document.getElementById("prot-note").value.trim(),
        },
      });
      document.getElementById("prot-entry").value = "";
      document.getElementById("prot-note").value = "";
      toast("Protected IP added.", "ok");
      await loadAdminView();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("btn-refresh-protected").addEventListener("click", async () => {
    try {
      await api("/api/admin/protected-ips/refresh", { method: "POST" });
      toast("System protected IPs refreshed.", "ok");
      await loadAdminView();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/admin/users", {
        method: "POST",
        body: {
          username: document.getElementById("new-user-name").value.trim(),
          password: document.getElementById("new-user-pass").value,
          role: document.getElementById("new-user-role").value,
        },
      });
      document.getElementById("new-user-name").value = "";
      document.getElementById("new-user-pass").value = "";
      toast("User created.", "ok");
      await loadAdminView();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("btn-refresh-audit").addEventListener("click", loadAdminView);

  /* Bootstrap */
  (async function init() {
    try {
      const me = await api("/api/auth/me");
      state.user = me.user;
      state.csrfToken = me.csrf_token;
      showApp();
      switchTab("all");
    } catch (_err) {
      showLogin();
    }
  })();
})();
