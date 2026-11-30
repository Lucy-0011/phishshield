// PhishGuard Frontend Controller

let cachedSamples = [];

// Fetch sample emails on load
document.addEventListener("DOMContentLoaded", async () => {
    try {
        const res = await fetch("/api/samples");
        if (res.ok) {
            cachedSamples = await res.json();
        }
    } catch (err) {
        console.warn("Could not preload samples from API", err);
    }
});

function switchTab(mode) {
    const tabForm = document.getElementById("tab-form");
    const tabRaw = document.getElementById("tab-raw");
    const tabFile = document.getElementById("tab-file");

    const emailForm = document.getElementById("email-form");
    const rawView = document.getElementById("raw-view");
    const fileView = document.getElementById("file-view");

    // Reset styles
    [tabForm, tabRaw, tabFile].forEach(btn => {
        btn.className = "px-3 py-1.5 rounded-lg text-slate-400 hover:text-white transition-all";
    });

    [emailForm, rawView, fileView].forEach(view => view.classList.add("hidden"));

    if (mode === "form") {
        tabForm.className = "px-3 py-1.5 rounded-lg bg-cyan-600 text-white font-semibold transition-all";
        emailForm.classList.remove("hidden");
    } else if (mode === "raw") {
        tabRaw.className = "px-3 py-1.5 rounded-lg bg-cyan-600 text-white font-semibold transition-all";
        rawView.classList.remove("hidden");
    } else if (mode === "file") {
        tabFile.className = "px-3 py-1.5 rounded-lg bg-cyan-600 text-white font-semibold transition-all";
        fileView.classList.remove("hidden");
    }
}

function loadSample(sampleId) {
    const sample = cachedSamples.find(s => s.id === sampleId);
    if (!sample) return;

    // Switch to form tab
    switchTab("form");

    document.getElementById("input-sender").value = sample.sender || "";
    document.getElementById("input-reply-to").value = sample.reply_to || "";
    document.getElementById("input-subject").value = sample.subject || "";
    document.getElementById("input-body").value = sample.body || "";
    document.getElementById("input-attachments").value = (sample.attachments || []).join(", ");

    // Automatically trigger analysis
    submitAnalysis({
        sender: sample.sender,
        reply_to: sample.reply_to,
        subject: sample.subject,
        body: sample.body,
        attachments: sample.attachments || [],
    });
}

function clearForm() {
    document.getElementById("input-sender").value = "";
    document.getElementById("input-reply-to").value = "";
    document.getElementById("input-subject").value = "";
    document.getElementById("input-body").value = "";
    document.getElementById("input-attachments").value = "";
    document.getElementById("input-raw-text").value = "";
    document.getElementById("email-file-input").value = "";

    showEmptyState();
}

async function handleFormSubmit(event) {
    event.preventDefault();
    const sender = document.getElementById("input-sender").value.trim();
    const replyTo = document.getElementById("input-reply-to").value.trim();
    const subject = document.getElementById("input-subject").value.trim();
    const body = document.getElementById("input-body").value.trim();
    const rawAtts = document.getElementById("input-attachments").value.trim();

    const attachments = rawAtts ? rawAtts.split(",").map(s => s.trim()).filter(Boolean) : [];

    if (!body) {
        alert("Please enter email body content to analyze.");
        return;
    }

    await submitAnalysis({
        sender: sender,
        reply_to: replyTo,
        subject: subject,
        body: body,
        attachments: attachments,
    });
}

async function handleRawSubmit() {
    const rawText = document.getElementById("input-raw-text").value.trim();
    if (!rawText) {
        alert("Please paste raw RFC 822 email content.");
        return;
    }

    showLoadingState();

    try {
        const response = await fetch("/api/analyze-raw", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ raw_content: rawText }),
        });

        if (!response.ok) {
            throw new Error(`Server returned ${response.status}`);
        }

        const data = await response.json();
        renderResults(data);
    } catch (err) {
        alert("Analysis failed: " + err.message);
        showEmptyState();
    }
}

async function handleFileUpload() {
    const fileInput = document.getElementById("email-file-input");
    if (!fileInput.files || fileInput.files.length === 0) {
        alert("Please select an email file (.eml or .txt) to upload.");
        return;
    }

    const formData = new FormData();
    formData.append("file", fileInput.files[0]);

    showLoadingState();

    try {
        const response = await fetch("/api/analyze-file", {
            method: "POST",
            body: formData,
        });

        if (!response.ok) {
            throw new Error(`Server returned ${response.status}`);
        }

        const data = await response.json();
        renderResults(data);
    } catch (err) {
        alert("File analysis failed: " + err.message);
        showEmptyState();
    }
}

async function submitAnalysis(payload) {
    showLoadingState();

    try {
        const response = await fetch("/api/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
        });

        if (!response.ok) {
            throw new Error(`Server returned status ${response.status}`);
        }

        const data = await response.json();
        renderResults(data);
    } catch (err) {
        alert("Analysis request failed: " + err.message);
        showEmptyState();
    }
}

function showLoadingState() {
    document.getElementById("report-empty-state").classList.add("hidden");
    document.getElementById("report-results-card").classList.add("hidden");
    document.getElementById("report-loading-state").classList.remove("hidden");
}

function showEmptyState() {
    document.getElementById("report-loading-state").classList.add("hidden");
    document.getElementById("report-results-card").classList.add("hidden");
    document.getElementById("report-empty-state").classList.remove("hidden");
}

function renderResults(data) {
    document.getElementById("report-loading-state").classList.add("hidden");
    document.getElementById("report-empty-state").classList.add("hidden");
    const resultsCard = document.getElementById("report-results-card");
    resultsCard.classList.remove("hidden");

    // 1. Score & Verdict Banner
    const score = data.risk_score;
    const category = data.risk_category;
    const scoreNum = document.getElementById("score-number");
    const scoreBar = document.getElementById("score-bar");
    const verdictTitle = document.getElementById("verdict-title");
    const verdictBadge = document.getElementById("verdict-badge");
    const verdictBanner = document.getElementById("verdict-banner");
    const verdictSummary = document.getElementById("verdict-summary");

    scoreNum.textContent = score;
    scoreBar.style.width = `${score}%`;
    verdictSummary.textContent = data.summary;

    // Reset styles
    verdictBanner.className = "rounded-2xl p-6 border shadow-2xl transition-all ";

    if (category === "High Phishing Risk") {
        verdictBanner.classList.add("glow-danger");
        verdictTitle.textContent = "High Phishing Danger Detected";
        verdictBadge.className = "px-2.5 py-1 rounded-full text-[11px] font-bold tracking-wider uppercase inline-block mb-1.5 bg-rose-500/20 text-rose-400 border border-rose-500/40";
        verdictBadge.textContent = "High Phishing Risk";
        scoreNum.className = "text-3xl font-extrabold font-mono text-rose-400";
        scoreBar.className = "h-2.5 rounded-full bg-rose-500 transition-all duration-700";
    } else if (category === "Suspicious") {
        verdictBanner.classList.add("glow-warning");
        verdictTitle.textContent = "Suspicious Email Characteristics";
        verdictBadge.className = "px-2.5 py-1 rounded-full text-[11px] font-bold tracking-wider uppercase inline-block mb-1.5 bg-amber-500/20 text-amber-400 border border-amber-500/40";
        verdictBadge.textContent = "Suspicious Email";
        scoreNum.className = "text-3xl font-extrabold font-mono text-amber-400";
        scoreBar.className = "h-2.5 rounded-full bg-amber-500 transition-all duration-700";
    } else {
        verdictBanner.classList.add("glow-safe");
        verdictTitle.textContent = "Legitimate / Low Risk Profile";
        verdictBadge.className = "px-2.5 py-1 rounded-full text-[11px] font-bold tracking-wider uppercase inline-block mb-1.5 bg-emerald-500/20 text-emerald-400 border border-emerald-500/40";
        verdictBadge.textContent = "Legitimate (Safe)";
        scoreNum.className = "text-3xl font-extrabold font-mono text-emerald-400";
        scoreBar.className = "h-2.5 rounded-full bg-emerald-500 transition-all duration-700";
    }

    // 2. Indicators List
    const indCount = document.getElementById("indicator-count");
    const indContainer = document.getElementById("indicators-container");
    indCount.textContent = data.indicators.length;
    indContainer.innerHTML = "";

    if (data.indicators.length === 0) {
        indContainer.innerHTML = `
            <div class="text-xs text-slate-400 p-3 rounded-xl bg-slate-900/50 border border-slate-800 text-center">
                <i class="fa-solid fa-circle-check text-emerald-400 mr-1.5"></i> No negative threat indicators identified.
            </div>
        `;
    } else {
        data.indicators.forEach(ind => {
            const badgeClass = `badge-${ind.severity.toLowerCase()}`;
            const item = document.createElement("div");
            item.className = "p-3 rounded-xl bg-slate-900/70 border border-slate-800 space-y-1";
            item.innerHTML = `
                <div class="flex items-center justify-between gap-2">
                    <span class="text-xs font-semibold text-white flex items-center gap-1.5">
                        <i class="fa-solid fa-circle-dot text-[10px] text-cyan-400"></i> ${escapeHtml(ind.title)}
                    </span>
                    <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${badgeClass}">
                        ${escapeHtml(ind.severity)}
                    </span>
                </div>
                <div class="text-[11px] text-slate-400 leading-normal">
                    ${escapeHtml(ind.detail)}
                </div>
            `;
            indContainer.appendChild(item);
        });
    }

    // 3. URLs Found
    const urlCount = document.getElementById("url-count");
    const urlContainer = document.getElementById("urls-container");
    urlCount.textContent = data.urls_found.length;
    urlContainer.innerHTML = "";

    if (data.urls_found.length === 0) {
        urlContainer.innerHTML = `
            <div class="text-xs text-slate-400 p-3 rounded-xl bg-slate-900/50 border border-slate-800 text-center">
                No external links detected in message body.
            </div>
        `;
    } else {
        data.urls_found.forEach(u => {
            const urlItem = document.createElement("div");
            urlItem.className = "p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 font-mono text-[11px] space-y-1";
            
            let badges = "";
            if (u.is_ip) badges += `<span class="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-400 text-[10px] mr-1">Raw IP</span>`;
            if (u.is_shortener) badges += `<span class="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-400 text-[10px] mr-1">Shortener</span>`;
            if (u.is_suspicious_tld) badges += `<span class="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-400 text-[10px] mr-1">High-Risk TLD</span>`;

            urlItem.innerHTML = `
                <div class="flex items-center justify-between gap-2">
                    <span class="text-cyan-400 truncate font-semibold" title="${escapeHtml(u.url)}">${escapeHtml(u.domain || u.url)}</span>
                    <div>${badges}</div>
                </div>
                <div class="text-slate-400 text-[10px] truncate">${escapeHtml(u.url)}</div>
            `;
            urlContainer.appendChild(urlItem);
        });
    }

    // 4. Actionable Recommendations
    const recContainer = document.getElementById("recommendations-container");
    recContainer.innerHTML = "";
    data.recommendations.forEach(rec => {
        const li = document.createElement("li");
        li.className = "flex items-start gap-2 text-slate-300";
        li.innerHTML = `
            <i class="fa-solid fa-arrow-right text-cyan-400 text-[10px] mt-1 shrink-0"></i>
            <span>${escapeHtml(rec)}</span>
        `;
        recContainer.appendChild(li);
    });
}

function escapeHtml(text) {
    if (!text) return "";
    return text
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}
