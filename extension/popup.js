const scanButton = document.getElementById("scanButton");
const resultDiv = document.getElementById("result");
const historyDiv = document.getElementById("history");

const tabScan = document.getElementById("tab-scan");
const tabHistory = document.getElementById("tab-history");
const scanTabDiv = document.getElementById("scan-tab");
const historyTabDiv = document.getElementById("history-tab");

// Tab switching
tabScan.onclick = () => {
  tabScan.classList.add("active");
  tabHistory.classList.remove("active");
  scanTabDiv.style.display = "block";
  historyTabDiv.style.display = "none";
  resultDiv.scrollTop = 0;
};

tabHistory.onclick = () => {
  tabHistory.classList.add("active");
  tabScan.classList.remove("active");
  scanTabDiv.style.display = "none";
  historyTabDiv.style.display = "block";
  renderHistory();
};

function saveScanToHistory(scan) {
  const history = JSON.parse(localStorage.getItem("scanHistory") || "[]");
  history.unshift(scan);
  if(history.length > 20) history.pop(); // keep max 20 scans
  localStorage.setItem("scanHistory", JSON.stringify(history));
}

function renderHistory() {
  const history = JSON.parse(localStorage.getItem("scanHistory") || "[]");
  if(history.length === 0) {
    historyDiv.innerHTML = "<p>No scan history yet.</p>";
    return;
  }
  historyDiv.innerHTML = "";
  history.forEach(item => {
    const d = new Date(item.timestamp);
    const dateStr = d.toLocaleString();
    const safeLevel = item.verdict.includes("safe") ? "🟢" :
                      item.verdict.includes("dangerous") ? "🔴" :
                      "🟠";
    const div = document.createElement("div");
    div.className = "history-item";
    div.innerHTML = `
      <strong>${item.url}</strong> <span class="small-muted">${dateStr}</span><br />
      Risk: ${safeLevel} <em>${item.verdict}</em><br />
      <details>
        <summary>Details</summary>
        <pre style="white-space: pre-wrap;">${JSON.stringify(item.report, null, 2)}</pre>
      </details>
    `;
    historyDiv.appendChild(div);
  });
}

function colorGrade(grade) {
  if (grade === "A") return "#4caf50"; // green
  if (grade === "B") return "#8bc34a"; // lime
  if (grade === "C") return "#ffeb3b"; // yellow
  if (grade === "D") return "#ff9800"; // orange
  return "#f44336"; // red for F or unknown
}

function gradeScan(report) {
  // Simple grading logic - tweak as needed
  let score = 100;

  if (report.http_status !== 200) score -= 20;
  if (report.missing_security_headers.length > 2) score -= 15;
  if (!report.csp_ok) score -= 10;
  if (!report.csp_report_uri_present) score -= 5;
  if (report.insecure_cookies.length > 0) score -= 10;
  if (report.trackers_detected.length > 0) score -= 10;
  if (!report.hsts_enabled) score -= 10;
  if (report.redirects > 2) score -= 5;
  if (report.mixed_content) score -= 15;
  if (!report.x_content_type_options) score -= 10;
  if (!report.x_frame_options) score -= 10;
  if (!report.permissions_policy_present) score -= 5;
  if (!report.sri_present) score -= 5;
  if (report.downgrade_redirects) score -= 15;

  if (score >= 85) return "A";
  if (score >= 70) return "B";
  if (score >= 50) return "C";
  if (score >= 30) return "D";
  return "F";
}

function verdictText(grade) {
  switch(grade) {
    case "A": return "This site is very safe ✅";
    case "B": return "This site is mostly safe 👍";
    case "C": return "This site has some potential risks ⚠️";
    case "D": return "This site is potentially dangerous ⚠️";
    case "F": return "This site is dangerous ❌";
    default: return "Unknown safety status";
  }
}

function formatArray(label, arr) {
  if (arr.length === 0) return `<p><strong>${label}:</strong> None</p>`;
  return `<p><strong>${label}:</strong></p><ul>${arr.map(i => `<li>${i}</li>`).join('')}</ul>`;
}

function formatInsecureCookies(cookies) {
  if (cookies.length === 0) return `<p><strong>Insecure Cookies:</strong> None</p>`;
  let html = `<p><strong>Insecure Cookies:</strong></p><ul>`;
  cookies.forEach(cookieObj => {
    for (const [name, flags] of Object.entries(cookieObj)) {
      html += `<li><b>${name}</b>: ${flags.join(", ")}</li>`;
    }
  });
  html += "</ul>";
  return html;
}

scanButton.onclick = () => {
  resultDiv.innerHTML = "<p>Scanning...</p>";
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    let url = tabs[0].url;
    fetch("http://localhost:5000/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    })
      .then(res => res.json())
      .then(data => {
        if (data.error) {
          resultDiv.innerHTML = `<p class="error">Error: ${data.error}</p>`;
          return;
        }
        const report = data.report;
        const grade = gradeScan(report);
        const gradeColor = colorGrade(grade);
        const verdict = verdictText(grade);

        let html = `<div class="grade" style="background-color:${gradeColor}">Grade: ${grade}</div>`;
        html += `<div class="verdict">${verdict}</div>`;
        html += `<p><strong>SSL Expiry:</strong> ${report.ssl_certificate_valid_until}</p>`;
        html += `<p><strong>HTTP Status:</strong> ${report.http_status}</p>`;

        html += formatArray("Missing Security Headers", report.missing_security_headers);
        html += `<p><strong>CSP Present and Valid:</strong> ${report.csp_ok ? "✅" : "❌"}</p>`;
        html += `<p><strong>CSP Report URI Present:</strong> ${report.csp_report_uri_present ? "✅" : "❌"}</p>`;

        html += formatInsecureCookies(report.insecure_cookies);
        html += formatArray("Trackers Detected", report.trackers_detected);

        html += `<p><strong>HSTS Enabled:</strong> ${report.hsts_enabled ? "✅" : "❌"}</p>`;
        html += `<p><strong>Redirect Count:</strong> ${report.redirects}</p>`;
        html += `<p><strong>Mixed Content:</strong> ${report.mixed_content ? "❌" : "✅"}</p>`;
        html += `<p><strong>X-Content-Type-Options:</strong> ${report.x_content_type_options ? "✅" : "❌"}</p>`;
        html += `<p><strong>X-Frame-Options:</strong> ${report.x_frame_options ? "✅" : "❌"}</p>`;
        html += `<p><strong>Permissions Policy Present:</strong> ${report.permissions_policy_present ? "✅" : "❌"}</p>`;
        html += `<p><strong>Subresource Integrity (SRI) Present:</strong> ${report.sri_present ? "✅" : "❌"}</p>`;
        html += `<p><strong>Downgrade Redirects Detected:</strong> ${report.downgrade_redirects ? "❌" : "✅"}</p>`;

        resultDiv.innerHTML = html;

        // Save to history
        const scanRecord = {
          url,
          timestamp: new Date().toISOString(),
          report,
          grade,
          verdict
        };
        saveScanToHistory(scanRecord);
      })
      .catch(e => {
        resultDiv.innerHTML = `<p class="error">Scan failed: ${e.message}</p>`;
      });
  });
};
