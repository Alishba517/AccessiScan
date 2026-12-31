/* AccessiScan progressive-enhancement JS (strictly CSP-safe, zero inline handlers) */
(function () {
  "use strict";

  function getCsrf() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  // Mobile navigation rail toggle
  var menuBtn = document.getElementById("mobile-menu-btn");
  var navRail = document.getElementById("nav-rail");
  if (menuBtn && navRail) {
    menuBtn.addEventListener("click", function () {
      var isOpen = navRail.classList.toggle("open");
      menuBtn.setAttribute("aria-expanded", String(isOpen));
    });
  }

  // New Audit: URL vs Upload tab toggle
  var tabBtns = document.querySelectorAll("[data-audit-tab]");
  if (tabBtns.length) {
    var modeInput = document.getElementById("audit-mode-input");
    var urlPanel = document.getElementById("panel-url");
    var uploadPanel = document.getElementById("panel-upload");
    function setTab(tab) {
      tabBtns.forEach(function (b) {
        var active = b.getAttribute("data-audit-tab") === tab;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      if (modeInput) modeInput.value = tab;
      if (urlPanel) urlPanel.hidden = tab !== "url";
      if (uploadPanel) uploadPanel.hidden = tab !== "upload";
    }
    tabBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        setTab(b.getAttribute("data-audit-tab"));
      });
    });

    // Live URL validation button
    var validateBtn = document.getElementById("validate-url-btn");
    var urlInput = document.getElementById("audit-url-input");
    var valResult = document.getElementById("url-validation-result");
    if (validateBtn && urlInput && valResult) {
      validateBtn.addEventListener("click", function () {
        var url = urlInput.value.trim();
        valResult.hidden = false;
        valResult.className = "alert alert-info";
        valResult.textContent = "Checking URL safety and format...";
        fetch("/api/validate-url", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": getCsrf() },
          body: JSON.stringify({ url: url }),
        })
          .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, data: d }; }); })
          .then(function (res) {
            if (res.ok && res.data.valid) {
              valResult.className = "alert alert-success";
              valResult.textContent = "URL is valid and publicly reachable: " + res.data.normalised_url;
            } else {
              var msg = (res.data.error && res.data.error.message) || "Invalid URL.";
              var act = (res.data.error && res.data.error.suggested_action) || "";
              valResult.className = "alert alert-error";
              valResult.textContent = msg + (act ? " " + act : "");
            }
          })
          .catch(function () {
            valResult.className = "alert alert-error";
            valResult.textContent = "Could not reach validation endpoint.";
          });
      });
    }

    // Drag & drop HTML file upload
    var dropzone = document.getElementById("upload-dropzone");
    var fileInput = document.getElementById("html-file-input");
    var fileStatus = document.getElementById("upload-file-name");
    var browseBtn = document.getElementById("browse-files-btn");
    if (browseBtn && fileInput) {
      browseBtn.addEventListener("click", function () { fileInput.click(); });
    }
    if (fileInput && fileStatus) {
      fileInput.addEventListener("change", function () {
        if (fileInput.files && fileInput.files.length) {
          var f = fileInput.files[0];
          fileStatus.textContent = "Selected: " + f.name + " (" + Math.max(1, Math.round(f.size / 1024)) + " KB)";
        }
      });
    }
    if (dropzone && fileInput) {
      ["dragenter", "dragover"].forEach(function (ev) {
        dropzone.addEventListener(ev, function (e) {
          e.preventDefault();
          dropzone.classList.add("dragover");
        });
      });
      ["dragleave", "drop"].forEach(function (ev) {
        dropzone.addEventListener(ev, function (e) {
          e.preventDefault();
          dropzone.classList.remove("dragover");
        });
      });
      dropzone.addEventListener("drop", function (e) {
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
          fileInput.files = e.dataTransfer.files;
          var f = e.dataTransfer.files[0];
          if (fileStatus) {
            fileStatus.textContent = "Selected: " + f.name + " (" + Math.max(1, Math.round(f.size / 1024)) + " KB)";
          }
        }
      });
    }
  }

  // Live Progress Polling (FR-20, NFR-03 live region)
  var progressRoot = document.getElementById("progress-root");
  if (progressRoot) {
    var auditId = progressRoot.getAttribute("data-audit-id");
    var pctEl = document.getElementById("progress-pct");
    var barEl = document.getElementById("progress-bar-fill");
    var stageEl = document.getElementById("progress-stage");
    var liveEl = document.getElementById("progress-live-region");
    var cancelBtn = document.getElementById("cancel-audit-btn");
    var workersBox = document.getElementById("worker-status-list");
    var lastAnnounced = "";

    var stageLabels = {
      queued: "Queued — waiting for an available audit slot...",
      fetching: "Stage 1 of 3 — Fetching page and freezing snapshot...",
      analyzing: "Stage 2 of 3 — Running 6 worker threads toward barrier...",
      aggregating: "Stage 3 of 3 — Barrier released. Merging findings & scoring...",
      completed: "Completed — redirecting to results...",
      completed_partial: "Completed with partial results — redirecting...",
      failed: "Audit failed.",
      cancelled: "Audit cancelled.",
    };

    function badgeClass(st) {
      if (st === "completed") return "badge badge-success";
      if (st === "running") return "badge badge-running";
      if (st === "failed" || st === "timed_out") return "badge badge-error";
      return "badge badge-neutral";
    }

    if (cancelBtn) {
      cancelBtn.addEventListener("click", function () {
        cancelBtn.disabled = true;
        fetch("/api/audits/" + auditId + "/cancel", {
          method: "POST",
          headers: { "X-CSRF-Token": getCsrf() },
        }).then(function () { window.location.reload(); });
      });
    }

    function poll() {
      fetch("/api/audits/" + auditId)
        .then(function (r) { return r.json(); })
        .then(function (data) {
          var audit = data.audit;
          var pct = audit.progress_pct || 0;
          if (pctEl) pctEl.textContent = pct + "%";
          if (barEl) barEl.style.width = pct + "%";
          var msg = stageLabels[audit.status] || audit.status;
          if (stageEl) stageEl.textContent = msg;
          if (liveEl && msg !== lastAnnounced) {
            liveEl.textContent = msg + " " + pct + "% complete.";
            lastAnnounced = msg;
          }
          if (workersBox && Array.isArray(data.checks) && data.checks.length) {
            data.checks.forEach(function (cr) {
              var badge = document.getElementById("worker-badge-" + cr.worker);
              var meta = document.getElementById("worker-meta-" + cr.worker);
              if (badge) {
                badge.className = badgeClass(cr.status);
                badge.textContent = cr.status.replace("_", " ").toUpperCase();
              }
              if (meta && cr.duration_ms !== null && cr.duration_ms !== undefined) {
                meta.textContent = cr.duration_ms + " ms · " + cr.issues_found + " finding(s)";
              }
            });
          }
          if (audit.status === "completed" || audit.status === "completed_partial") {
            window.location.href = "/audits/" + auditId;
            return;
          }
          if (audit.status === "failed" || audit.status === "cancelled") {
            window.location.reload();
            return;
          }
          setTimeout(poll, 700);
        })
        .catch(function () {
          setTimeout(poll, 1500);
        });
    }
    setTimeout(poll, 400);
  }

  // Detailed Report: Filter issues by impact / category / result type
  var filterImpact = document.getElementById("filter-impact");
  var filterCategory = document.getElementById("filter-category");
  var filterType = document.getElementById("filter-type");
  var issueCards = document.querySelectorAll("[data-issue-card]");
  var filterCount = document.getElementById("filter-result-count");
  function applyFilters() {
    if (!issueCards.length) return;
    var imp = filterImpact ? filterImpact.value : "all";
    var cat = filterCategory ? filterCategory.value : "all";
    var typ = filterType ? filterType.value : "all";
    var shown = 0;
    issueCards.forEach(function (card) {
      var okImp = imp === "all" || card.getAttribute("data-impact") === imp;
      var okCat = cat === "all" || card.getAttribute("data-category") === cat;
      var okTyp = typ === "all" || card.getAttribute("data-type") === typ;
      var show = okImp && okCat && okTyp;
      card.hidden = !show;
      if (show) shown++;
    });
    if (filterCount) {
      filterCount.textContent = "Showing " + shown + " of " + issueCards.length + " issues";
    }
  }
  [filterImpact, filterCategory, filterType].forEach(function (el) {
    if (el) el.addEventListener("change", applyFilters);
  });

  // Copy corrected code buttons
  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var targetId = btn.getAttribute("data-copy-target");
      var el = document.getElementById(targetId);
      if (!el) return;
      var text = el.textContent || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          var orig = btn.textContent;
          btn.textContent = "Copied!";
          setTimeout(function () { btn.textContent = orig; }, 1400);
        });
      }
    });
  });

  // Mark issue as reviewed (persisted to SQLite)
  document.querySelectorAll("[data-review-issue]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var id = btn.getAttribute("data-review-issue");
      btn.disabled = true;
      fetch("/api/issues/" + id + "/review", {
        method: "POST",
        headers: { "X-CSRF-Token": getCsrf() },
      })
        .then(function (r) { return r.json(); })
        .then(function (data) {
          var card = btn.closest("[data-issue-card]");
          if (data.reviewed) {
            btn.textContent = "Reviewed ✓";
            btn.className = "btn btn-secondary btn-sm";
            if (card) card.classList.add("is-reviewed");
          } else {
            btn.textContent = "Mark as reviewed";
            btn.className = "btn btn-accent btn-sm";
            if (card) card.classList.remove("is-reviewed");
          }
        })
        .finally(function () { btn.disabled = false; });
    });
  });

  // Manual checklist persistence
  var checklistForm = document.getElementById("manual-checklist-form");
  if (checklistForm) {
    var clAuditId = checklistForm.getAttribute("data-audit-id");
    var clStatus = document.getElementById("checklist-save-status");
    checklistForm.querySelectorAll("input[type='checkbox']").forEach(function (cb) {
      cb.addEventListener("change", function () {
        var payload = {};
        checklistForm.querySelectorAll("input[type='checkbox']").forEach(function (c) {
          payload[c.name] = c.checked;
        });
        fetch("/api/audits/" + clAuditId + "/checklist", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": getCsrf() },
          body: JSON.stringify(payload),
        }).then(function () {
          if (clStatus) {
            clStatus.textContent = "Checklist saved.";
            setTimeout(function () { clStatus.textContent = ""; }, 2000);
          }
        });
      });
    });
  }

  // Print report buttons (CSP-safe replacement for inline onclick)
  document.querySelectorAll("[data-print-report]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      window.print();
    });
  });

  // Confirm delete account / delete audit forms
  document.querySelectorAll("[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      var msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        e.preventDefault();
      }
    });
  });
})();
