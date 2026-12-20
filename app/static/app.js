(() => {
  const SAMPLES = {
    insecure_py: {
      title: "auth_handler.py (PR #42)",
      language: "python",
      code: `import os
import sqlite3
import hashlib
import pickle
import unused_helper

DB_PASSWORD = "SuperSecretProdPassword99"
OPENAI_KEY = "sk-example0123456789abcdef012345"

def authenticate_user(username, password, cache={}):
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    query = f"SELECT id, role FROM users WHERE username = '{username}'"
    cur.execute(query)
    row = cur.fetchone()
    pw_hash = hashlib.md5(password.encode()).hexdigest()
    try:
        token = eval(username)
        session = pickle.loads(b"sample")
        if row == None:
            return False
    except:
        pass
    os.system(f"echo login {username}")
    return row is not None and bool(pw_hash or token or session)
`,
    },
    complex_py: {
      title: "order_discount_engine.py",
      language: "python",
      code: `def calculate_discount(order, user, coupon, region, holiday, items, flags):
    total = 0
    for i in range(len(items)):
        price = items[i]["price"]
        if user["vip"]:
            if order["amount"] > 500:
                if region == "IN":
                    if coupon:
                        if holiday:
                            total += price * 0.65
                        elif flags.get("flash"):
                            total += price * 0.70
                        else:
                            total += price * 0.75
                    else:
                        total += price * 0.80
                else:
                    total += price * 0.85
            elif order["amount"] > 200:
                total += price * 0.90
            else:
                total += price * 0.95
        else:
            if coupon and order["amount"] > 100:
                total += price * 0.92
            elif holiday:
                total += price * 0.94
            else:
                total += price
    return total
`,
    },
    unsafe_sql: {
      title: "reporting_queries.sql",
      language: "sql",
      code: `-- Daily analytics cleanup and reporting queries
SELECT * FROM orders, customers
WHERE LOWER(customers.email) LIKE '%@gmail.com'
AND orders.customer_id NOT IN (SELECT id FROM blocked_users)
ORDER BY RAND();

DELETE FROM audit_logs;

SELECT id, total_amount FROM invoices
WHERE status = 'PENDING' AND user_name = '\${user_input}';
`,
    },
    clean_py: {
      title: "pricing_utils.py",
      language: "python",
      code: `"""Clean, typed pricing helpers."""

from decimal import Decimal


def apply_percentage_discount(amount: Decimal, percent: Decimal) -> Decimal:
    """Apply a bounded percentage discount to a non-negative monetary amount."""
    if amount < Decimal("0"):
        raise ValueError("Amount must be non-negative.")
    if not (Decimal("0") <= percent <= Decimal("100")):
        raise ValueError("Discount percent must be between 0 and 100.")
    multiplier = Decimal("1") - (percent / Decimal("100"))
    return (amount * multiplier).quantize(Decimal("0.01"))
`,
    },
  };

  let currentReview = null;
  let activeFilter = "all";

  const el = {
    modeBadge: document.getElementById("modeBadge"),
    kpiTotal: document.getElementById("kpiTotal"),
    kpiAvg: document.getElementById("kpiAvg"),
    kpiFindings: document.getElementById("kpiFindings"),
    kpiSecrets: document.getElementById("kpiSecrets"),
    titleInput: document.getElementById("titleInput"),
    languageSelect: document.getElementById("languageSelect"),
    fileInput: document.getElementById("fileInput"),
    codeInput: document.getElementById("codeInput"),
    charCount: document.getElementById("charCount"),
    clearBtn: document.getElementById("clearBtn"),
    analyzeBtn: document.getElementById("analyzeBtn"),
    errorBanner: document.getElementById("errorBanner"),
    emptyState: document.getElementById("emptyState"),
    reportContent: document.getElementById("reportContent"),
    exportActions: document.getElementById("exportActions"),
    copyMdBtn: document.getElementById("copyMdBtn"),
    downloadMdBtn: document.getElementById("downloadMdBtn"),
    scoreRing: document.getElementById("scoreRing"),
    scoreValue: document.getElementById("scoreValue"),
    gradeValue: document.getElementById("gradeValue"),
    reportTitle: document.getElementById("reportTitle"),
    langBadge: document.getElementById("langBadge"),
    secretBadge: document.getElementById("secretBadge"),
    reportSummary: document.getElementById("reportSummary"),
    aiNoteBox: document.getElementById("aiNoteBox"),
    aiNoteText: document.getElementById("aiNoteText"),
    metricsRow: document.getElementById("metricsRow"),
    findingsList: document.getElementById("findingsList"),
    historyContainer: document.getElementById("historyContainer"),
    cntAll: document.getElementById("cntAll"),
    cntCritical: document.getElementById("cntCritical"),
    cntHigh: document.getElementById("cntHigh"),
    cntMedium: document.getElementById("cntMedium"),
    cntLow: document.getElementById("cntLow"),
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function scoreColor(score) {
    if (score >= 90) return "#10b981";
    if (score >= 80) return "#38bdf8";
    if (score >= 65) return "#eab308";
    if (score >= 50) return "#f97316";
    return "#f43f5e";
  }

  function showError(msg) {
    if (!msg) {
      el.errorBanner.classList.add("hidden");
      el.errorBanner.textContent = "";
      return;
    }
    el.errorBanner.textContent = msg;
    el.errorBanner.classList.remove("hidden");
  }

  function updateCharCount() {
    const n = el.codeInput.value.length;
    el.charCount.textContent = `${n.toLocaleString()} chars · Secrets are auto-redacted before storage or LLM handoff`;
  }

  function renderFindings() {
    if (!currentReview) return;
    const filtered = activeFilter === "all"
      ? currentReview.findings
      : currentReview.findings.filter((f) => f.severity === activeFilter);

    if (filtered.length === 0) {
      el.findingsList.innerHTML = `<div class="empty-state" style="padding:1.5rem"><p>${
        currentReview.findings.length === 0
          ? "Zero issues triggered across security, bug-risk, performance, and maintainability checks."
          : "No findings match the selected severity filter."
      }</p></div>`;
      return;
    }

    el.findingsList.innerHTML = filtered
      .map((f) => {
        const cweBadge = f.cwe
          ? `<span class="badge badge-rule">${escapeHtml(f.cwe)}</span>`
          : "";
        return `
          <article class="finding-card ${escapeHtml(f.severity)}">
            <div class="finding-head">
              <span class="finding-title">${escapeHtml(f.title)}</span>
              <div class="finding-badges">
                <span class="badge badge-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
                <span class="badge badge-rule">${escapeHtml(f.rule_id)}</span>
                ${cweBadge}
                <span class="badge badge-rule">L${escapeHtml(f.line)}</span>
              </div>
            </div>
            <pre class="snippet"><code>${escapeHtml(f.snippet)}</code></pre>
            <p class="finding-detail"><strong>Why:</strong> ${escapeHtml(f.explanation)}</p>
            <p class="finding-detail finding-fix"><strong>Fix:</strong> ${escapeHtml(f.suggestion)}</p>
          </article>
        `;
      })
      .join("");
  }

  function renderReview(review) {
    currentReview = review;
    activeFilter = "all";
    document.querySelectorAll(".filter-chip").forEach((b) => {
      b.classList.toggle("active", b.dataset.severity === "all");
    });

    el.emptyState.classList.add("hidden");
    el.reportContent.classList.remove("hidden");
    el.exportActions.classList.remove("hidden");

    const color = scoreColor(review.score);
    const deg = Math.round((review.score / 100) * 360);
    el.scoreRing.style.background = `conic-gradient(${color} ${deg}deg, #334155 ${deg}deg)`;
    el.scoreValue.textContent = review.score;
    el.scoreValue.style.color = color;
    el.gradeValue.textContent = `Grade ${review.grade}`;

    el.reportTitle.textContent = review.title;
    el.langBadge.textContent = review.language.toUpperCase();
    if (review.secrets_redacted > 0) {
      el.secretBadge.textContent = `${review.secrets_redacted} Secret${review.secrets_redacted > 1 ? "s" : ""} Redacted`;
      el.secretBadge.classList.remove("hidden");
    } else {
      el.secretBadge.classList.add("hidden");
    }
    el.reportSummary.textContent = review.summary;

    if (review.ai_note) {
      el.aiNoteText.textContent = review.ai_note;
      el.aiNoteBox.classList.remove("hidden");
    } else {
      el.aiNoteBox.classList.add("hidden");
    }

    const m = review.metrics;
    const chips = [
      `${m.code_lines} code line${m.code_lines === 1 ? "" : "s"}`,
      `${m.comment_lines} comment${m.comment_lines === 1 ? "" : "s"}`,
    ];
    if (review.language === "python") {
      chips.push(`${m.functions} funcs`, `${m.classes} classes`);
      chips.push(`max CC: ${m.max_cyclomatic_complexity}`, `max depth: ${m.max_nesting_depth}`);
    } else {
      chips.push(`${m.sql_statements} SQL stmt(s)`);
    }
    el.metricsRow.innerHTML = chips.map((c) => `<span class="metric-chip">${escapeHtml(c)}</span>`).join("");

    const c = review.severity_counts;
    el.cntAll.textContent = review.findings.length;
    el.cntCritical.textContent = c.critical;
    el.cntHigh.textContent = c.high;
    el.cntMedium.textContent = c.medium;
    el.cntLow.textContent = c.low;

    renderFindings();
  }

  async function refreshHealth() {
    try {
      const res = await fetch("/api/health");
      const data = await res.json();
      if (data.llm_configured) {
        el.modeBadge.textContent = "Hybrid Static + LLM (Secret-Redacted)";
        el.modeBadge.className = "pill pill-safe";
      } else {
        el.modeBadge.textContent = "Offline Deterministic Engine · DB OK";
        el.modeBadge.className = "pill pill-info";
      }
    } catch {
      el.modeBadge.textContent = "API Unreachable";
      el.modeBadge.className = "pill pill-muted";
    }
  }

  async function refreshAnalyticsAndHistory() {
    const [aRes, hRes] = await Promise.all([fetch("/api/analytics"), fetch("/api/reviews?limit=15")]);
    if (aRes.ok) {
      const a = await aRes.json();
      el.kpiTotal.textContent = a.total_reviews;
      el.kpiAvg.textContent = a.total_reviews > 0 ? `${a.avg_score}/100` : "—";
      el.kpiFindings.textContent = a.total_findings;
      el.kpiSecrets.textContent = a.total_secrets_redacted;
    }

    if (!hRes.ok) return;
    const rows = await hRes.json();
    if (rows.length === 0) {
      el.historyContainer.innerHTML = `<p class="muted">No reviews recorded yet.</p>`;
      return;
    }
    el.historyContainer.innerHTML = `
      <table>
        <thead>
          <tr>
            <th>Title</th>
            <th>Lang</th>
            <th>Score</th>
            <th>Findings</th>
            <th>Redacted</th>
            <th>Created (UTC)</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          ${rows
            .map((r) => `
              <tr>
                <td>${escapeHtml(r.title)}</td>
                <td><span class="badge badge-rule">${escapeHtml(r.language)}</span></td>
                <td style="color:${scoreColor(r.score)};font-weight:700">${escapeHtml(r.score)} (${escapeHtml(r.grade)})</td>
                <td>${escapeHtml(r.finding_count)} (${escapeHtml(r.critical_count)} crit / ${escapeHtml(r.high_count)} high)</td>
                <td>${escapeHtml(r.secrets_redacted)}</td>
                <td class="muted">${escapeHtml(r.created_at.replace("T", " ").replace("+00:00", ""))}</td>
                <td>
                  <div class="history-actions">
                    <button type="button" class="btn btn-ghost btn-sm" data-open="${escapeHtml(r.id)}">Open</button>
                    <button type="button" class="btn btn-danger btn-sm" data-delete="${escapeHtml(r.id)}">Delete</button>
                  </div>
                </td>
              </tr>
            `)
            .join("")}
        </tbody>
      </table>
    `;

    el.historyContainer.querySelectorAll("[data-open]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const res = await fetch(`/api/reviews/${btn.dataset.open}`);
        if (res.ok) renderReview(await res.json());
      });
    });

    el.historyContainer.querySelectorAll("[data-delete]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const res = await fetch(`/api/reviews/${btn.dataset.delete}`, { method: "DELETE" });
        if (res.ok) {
          if (currentReview && String(currentReview.id) === btn.dataset.delete) {
            currentReview = null;
            el.reportContent.classList.add("hidden");
            el.exportActions.classList.add("hidden");
            el.emptyState.classList.remove("hidden");
          }
          await refreshAnalyticsAndHistory();
        }
      });
    });
  }

  async function runReview() {
    showError("");
    const code = el.codeInput.value;
    if (!code.trim()) {
      showError("Paste Python/SQL code or click a sample chip first.");
      return;
    }

    el.analyzeBtn.disabled = true;
    el.analyzeBtn.textContent = "Analyzing…";
    try {
      const res = await fetch("/api/reviews", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: el.titleInput.value.trim() || "Untitled Snippet",
          language: el.languageSelect.value,
          code,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showError(data.detail || "Review failed. Please verify your input.");
        return;
      }
      renderReview(data);
      await refreshAnalyticsAndHistory();
    } catch {
      showError("Unable to reach the CodeLens AI backend.");
    } finally {
      el.analyzeBtn.disabled = false;
      el.analyzeBtn.textContent = "Run Code Review";
    }
  }

  // Event wiring
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const s = SAMPLES[btn.dataset.sample];
      el.titleInput.value = s.title;
      el.languageSelect.value = s.language;
      el.codeInput.value = s.code;
      updateCharCount();
      showError("");
    });
  });

  document.querySelectorAll(".filter-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeFilter = btn.dataset.severity;
      document.querySelectorAll(".filter-chip").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderFindings();
    });
  });

  el.fileInput.addEventListener("change", async () => {
    const file = el.fileInput.files?.[0];
    if (!file) return;
    showError("");
    const form = new FormData();
    form.append("file", file);
    try {
      const res = await fetch(`/api/reviews/upload?title=${encodeURIComponent(file.name)}`, {
        method: "POST",
        body: form,
      });
      const data = await res.json();
      if (!res.ok) {
        showError(data.detail || "File upload failed.");
        return;
      }
      el.titleInput.value = file.name;
      el.languageSelect.value = data.language;
      el.codeInput.value = data.redacted_preview;
      updateCharCount();
      renderReview(data);
      await refreshAnalyticsAndHistory();
    } catch {
      showError("Unable to upload file to backend.");
    } finally {
      el.fileInput.value = "";
    }
  });

  el.copyMdBtn.addEventListener("click", async () => {
    if (!currentReview) return;
    const res = await fetch(`/api/reviews/${currentReview.id}/markdown`);
    if (!res.ok) return;
    const md = await res.text();
    try {
      await navigator.clipboard.writeText(md);
      el.copyMdBtn.textContent = "Copied!";
      setTimeout(() => { el.copyMdBtn.textContent = "Copy Markdown"; }, 1400);
    } catch {
      showError("Clipboard permission denied — use Download .md instead.");
    }
  });

  el.downloadMdBtn.addEventListener("click", async () => {
    if (!currentReview) return;
    const res = await fetch(`/api/reviews/${currentReview.id}/markdown`);
    if (!res.ok) return;
    const md = await res.text();
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `codelens-review-${currentReview.id}.md`;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  el.codeInput.addEventListener("input", updateCharCount);
  el.clearBtn.addEventListener("click", () => {
    el.titleInput.value = "";
    el.codeInput.value = "";
    updateCharCount();
    showError("");
  });
  el.analyzeBtn.addEventListener("click", runReview);

  // Initial load
  updateCharCount();
  refreshHealth();
  refreshAnalyticsAndHistory();
})();
