export const API_BASE = 'http://127.0.0.1:5000';

export const DEFAULT_READY_MESSAGE =
    ">> SYSTEM READY...\n\nMenunggu file arsip ZIP source code untuk dianalisis oleh agen AI.";

export const DEFAULT_GITHUB_READY_MESSAGE = 
    ">> SYSTEM READY...\n\nMenunggu URL Github untuk dilakukan analisis oleh agen AI.";

export const getReadyMessage = (mode = 'zip') =>
  mode === 'github' ? DEFAULT_GITHUB_READY_MESSAGE : DEFAULT_READY_MESSAGE;

export const pollJobStatus = (jobId, onUpdate, onComplete, onError) => {
    const interval = setInterval(async () => {
        try {
            const res = await fetch(`${API_BASE}/api/status/${jobId}`);
            const data = await res.json();

            if (!res.ok) {
                clearInterval(interval);
                onError(data.error || "Gagal memeriksa status analisis.");
                return;
            }

            if (onUpdate) {
                onUpdate(data);
            }

            if (data.status === "completed") {
                clearInterval(interval);
                onComplete(data.report);
            } else if (data.status === "failed") {
                clearInterval(interval);
                onError(data.message || "Analisis gagal dijalankan.");
            }
        } catch (err) {
            clearInterval(interval);
            onError("Koneksi ke server backend terputus saat memantau status.");
        }
    }, 3000);

    return interval;
};

export const getBaseFileName = (activeTargetName, selectedFile) => {
    const rawName = activeTargetName || selectedFile?.name;
    if (rawName) {
        return rawName.replace(/\.zip$/i, '');
    }
    return 'sast-agentic-audit';
};

export const escapeHtml = (text) =>
    String(text)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');

const formatInlineMarkdown = (rawLine) => {
    let html = escapeHtml(rawLine);
    html = html.replace(/`([^`\n]+)`/g, '<code class="pdf-code">$1</code>');
    html = html.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
    return html;
};

export const markdownToPrintHtml = (markdownText) => {
    const lines = String(markdownText || '').replace(/\r\n/g, '\n').split('\n');
    const out = [];
    let inCodeBlock = false;
    let codeLang = '';
    let codeLines = [];
    let listType = null;

    const closeList = () => {
        if (listType === 'ul') out.push('</ul>');
        if (listType === 'ol') out.push('</ol>');
        listType = null;
    };

    for (const line of lines) {
        const trimmed = line.trim();

        const fenceMatch = /^```(\w*)/.exec(trimmed);
        if (fenceMatch) {
            closeList();
            if (!inCodeBlock) {
                inCodeBlock = true;
                codeLang = fenceMatch[1] || '';
                codeLines = [];
            } else {
                const langBadge = codeLang
                    ? `<div class="pdf-code-lang">${escapeHtml(codeLang.toUpperCase())}</div>`
                    : '';
                out.push(
                    `<div class="pdf-code-wrap">${langBadge}<pre class="pdf-code-block">${escapeHtml(codeLines.join('\n'))}</pre></div>`
                );
                inCodeBlock = false;
                codeLang = '';
                codeLines = [];
            }
            continue;
        }

        if (inCodeBlock) {
            codeLines.push(line);
            continue;
        }

        if (!trimmed) {
            closeList();
            continue;
        }

        if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
            closeList();
            out.push('<hr class="pdf-divider" />');
            continue;
        }

        const headingMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
        if (headingMatch) {
            closeList();
            const level = Math.min(headingMatch[1].length + 1, 5); 
            out.push(`<h${level} class="pdf-h${level}">${formatInlineMarkdown(headingMatch[2])}</h${level}>`);
            continue;
        }

        const ulMatch = /^[-*]\s+(.+)$/.exec(trimmed);
        if (ulMatch) {
            if (listType !== 'ul') {
                closeList();
                out.push('<ul class="pdf-ul">');
                listType = 'ul';
            }
            out.push(`<li>${formatInlineMarkdown(ulMatch[1])}</li>`);
            continue;
        }

        const olMatch = /^\d+\.\s+(.+)$/.exec(trimmed);
        if (olMatch) {
            if (listType !== 'ol') {
                closeList();
                out.push('<ol class="pdf-ol">');
                listType = 'ol';
            }
            out.push(`<li>${formatInlineMarkdown(olMatch[1])}</li>`);
            continue;
        }

        closeList();
        out.push(`<p class="pdf-p">${formatInlineMarkdown(trimmed)}</p>`);
    }

    if (inCodeBlock && codeLines.length > 0) {
        out.push(`<pre class="pdf-code-block">${escapeHtml(codeLines.join('\n'))}</pre>`);
    }
    closeList();

    return out.join('\n');
};

export const downloadMarkdownReport = ({ report, activeTargetName, selectedFile }) => {
    const displayTarget = activeTargetName || selectedFile?.name || 'Source Code';
    const baseName = getBaseFileName(activeTargetName, selectedFile);
    const headerMeta = [
        `# SAST-Agentic Security Audit Report`,
        `- **Target:** ${displayTarget}`,
        `- **Generated At:** ${new Date().toLocaleString('id-ID')}`,
        ``,
        `---`,
        ``,
    ].join('\n');

    const blob = new Blob([headerMeta + report], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${baseName}-report.md`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
};

export const exportPdfReport = ({ report, activeTargetName, selectedFile }) => {
    const printWindow = window.open('', '_blank', 'width=960,height=760');
    if (!printWindow) {
        alert("Pop-up diblokir browser. Izinkan pop-up untuk mengekspor PDF.");
        return;
    }

    const countSeverity = (label) => {
        const regex = new RegExp(`\\b${label}\\b`, 'gi');
        const matches = report.match(regex);
        return matches ? matches.length : 0;
    };

    const criticalCount = countSeverity('Critical');
    const highCount = countSeverity('High');
    const mediumCount = countSeverity('Medium');
    const lowCount = countSeverity('Low');

    const baseName = escapeHtml(getBaseFileName(activeTargetName, selectedFile));
    const targetName = escapeHtml(activeTargetName || selectedFile?.name || 'Source Code');
    const generatedAt = escapeHtml(new Date().toLocaleString('id-ID'));
    const renderedBodyHtml = markdownToPrintHtml(report);

    printWindow.document.write(`
    <!DOCTYPE html>
    <html lang="id">
      <head>
        <meta charset="UTF-8" />
        <title>${baseName} - SAST-Agentic Report</title>
        <style>
          @page {
            size: A4;
            margin: 0;
          }
          * {
            box-sizing: border-box;
          }
          body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            color: #0f172a;
            margin: 0;
            padding: 12mm;
            line-height: 1.45;
            background: #ffffff;
            font-size: 11px;
          }
          .report-table {
            width: 100%;
            border-collapse: collapse;
          }
          .report-table thead {
            display: table-header-group;
          }
          .report-table tfoot {
            display: table-footer-group;
          }
          .report-table tbody tr {
            break-inside: avoid;
            page-break-inside: avoid;
          }
          .running-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 0 0 6px 0;
            margin-bottom: 10px;
            border-bottom: 1.5px solid #065f46;
            font-size: 10px;
            color: #065f46;
            font-weight: 700;
            background: #ffffff;
          }
          .running-header-target {
            color: #475569;
            font-weight: 600;
          }
          .report-banner {
            background: #064e3b;
            color: #ecfdf5;
            padding: 14px 18px;
            border-radius: 8px;
            margin-bottom: 12px;
          }
          .report-banner .tag {
            display: inline-block;
            font-size: 9.5px;
            letter-spacing: 1.2px;
            text-transform: uppercase;
            background: rgba(16, 185, 129, 0.25);
            border: 1px solid #34d399;
            color: #a7f3d0;
            padding: 2px 7px;
            border-radius: 4px;
            margin-bottom: 4px;
          }
          .report-banner h1 {
            margin: 0 0 2px 0;
            font-size: 18px;
          }
          .report-banner p {
            margin: 0;
            font-size: 11px;
            color: #d1fae5;
          }
          .meta-grid {
            display: flex;
            justify-content: space-between;
            gap: 10px;
            font-size: 11px;
            color: #334155;
            background: #f1f5f9;
            border: 1px solid #cbd5e1;
            border-radius: 6px;
            padding: 8px 12px;
            margin-bottom: 12px;
          }
          .summary-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 8px;
            margin-bottom: 14px;
          }
          .summary-card {
            border: 1px solid #e2e8f0;
            border-radius: 6px;
            padding: 8px 10px;
            text-align: center;
            background: #f8fafc;
          }
          .summary-card .count {
            font-size: 16px;
            font-weight: 700;
            display: block;
            line-height: 1.2;
          }
          .summary-card .label {
            font-size: 10px;
            color: #64748b;
            text-transform: uppercase;
          }
          .crit { border-top: 3px solid #dc2626; }
          .crit .count { color: #dc2626; }
          .high { border-top: 3px solid #ea580c; }
          .high .count { color: #ea580c; }
          .med  { border-top: 3px solid #d97706; }
          .med .count { color: #d97706; }
          .low  { border-top: 3px solid #0284c7; }
          .low .count { color: #0284c7; }
          .section-title {
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            color: #065f46;
            margin: 0 0 8px 0;
            break-after: avoid;
            page-break-after: avoid;
          }
          .findings-body {
            background: #ffffff;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            padding: 12px 16px;
            color: #1e293b;
          }
          .pdf-h2, .pdf-h3, .pdf-h4, .pdf-h5 {
            color: #064e3b;
            margin: 10px 0 4px 0;
            break-after: avoid;
            page-break-after: avoid;
          }
          .pdf-h2 { font-size: 15px; border-bottom: 1px solid #e2e8f0; padding-bottom: 3px; }
          .pdf-h3 { font-size: 13px; }
          .pdf-h4 { font-size: 12px; color: #0f766e; }
          .pdf-h5 { font-size: 11px; color: #334155; }
          .pdf-p {
            margin: 0 0 6px 0;
            line-height: 1.45;
          }
          .pdf-ul, .pdf-ol {
            margin: 2px 0 6px 0;
            padding-left: 18px;
          }
          .pdf-ul li, .pdf-ol li {
            margin-bottom: 2px;
            line-height: 1.42;
          }
          .pdf-divider {
            border: 0;
            border-top: 1px solid #e2e8f0;
            margin: 8px 0;
          }
          .pdf-code {
            font-family: Consolas, Monaco, 'Courier New', monospace;
            font-size: 10.5px;
            background: #f1f5f9;
            color: #065f46;
            border: 1px solid #cbd5e1;
            padding: 0.5px 4px;
            border-radius: 3px;
          }
          .pdf-code-wrap {
            margin: 6px 0 8px 0;
            border: 1px solid #cbd5e1;
            border-radius: 6px;
            overflow: hidden;
          }
          .pdf-code-lang {
            background: #e2e8f0;
            color: #0f172a;
            font-size: 9.5px;
            font-weight: 700;
            letter-spacing: 0.8px;
            padding: 3px 8px;
            break-after: avoid;
            page-break-after: avoid;
          }
          .pdf-code-block {
            margin: 0;
            padding: 8px 10px;
            background: #f8fafc;
            color: #0f172a;
            font-family: Consolas, Monaco, 'Courier New', monospace;
            font-size: 10px;
            line-height: 1.4;
            white-space: pre-wrap;
            word-break: break-word;
          }
          .print-footer {
            padding-top: 8px;
            margin-top: 8px;
            border-top: 1px solid #cbd5e1;
            font-size: 10px;
            color: #475569;
            text-align: center;
            font-weight: 600;
            background: #ffffff;
          }
        </style>
      </head>
      <body>
        <table class="report-table">
          <thead>
            <tr>
              <td>
                <div class="running-header">
                  <span>SAST-AGENTIC // SECURITY AUDIT REPORT</span>
                  <span class="running-header-target">Target: ${targetName}</span>
                </div>
              </td>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>
                <div class="report-banner">
                  <div class="tag">SAST-Agentic // Multi-Agent Static Analysis</div>
                  <h1>Laporan Hasil Analisis Kerentanan Kode</h1>
                  <p>Autonomous White-Box Penetration Testing &amp; AI Code Review System</p>
                </div>

                <div class="meta-grid">
                  <div><strong>Target Arsip:</strong> ${targetName}</div>
                  <div><strong>Waktu Cetak:</strong> ${generatedAt}</div>
                </div>

                <div class="summary-grid">
                  <div class="summary-card crit">
                    <span class="count">${criticalCount}</span>
                    <span class="label">Critical</span>
                  </div>
                  <div class="summary-card high">
                    <span class="count">${highCount}</span>
                    <span class="label">High</span>
                  </div>
                  <div class="summary-card med">
                    <span class="count">${mediumCount}</span>
                    <span class="label">Medium</span>
                  </div>
                  <div class="summary-card low">
                    <span class="count">${lowCount}</span>
                    <span class="label">Low</span>
                  </div>
                </div>

                <div class="section-title">Detail Temuan &amp; Rekomendasi Remediasi</div>
                <div class="findings-body">${renderedBodyHtml}</div>
              </td>
            </tr>
          </tbody>
          <tfoot>
            <tr>
              <td>
                <div class="print-footer">
                  SAST-Agentic &bull; Autonomous White-Box Penetration Testing &amp; AI Code Review System
                </div>
              </td>
            </tr>
          </tfoot>
        </table>

        <script>
          window.onload = function() {
            window.print();
          };
        </script>
      </body>
    </html>
  `);
    printWindow.document.close();
};