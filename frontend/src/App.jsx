import React, { useState, useEffect, useRef } from 'react';
import './styles/sastAgentic.css';
import {
  API_BASE,
  getReadyMessage,
  pollJobStatus,
  downloadMarkdownReport,
  exportPdfReport,
} from './utils/reportExport';
import MarkdownRenderer from './components/MarkdownRenderer';
import ScanHistoryPanel from './components/ScanHistoryPanel';

const isValidGithubUrl = (rawUrl) => {
  try {
    const parsed = new URL(rawUrl.trim());
    if (!['https:', 'http:'].includes(parsed.protocol)) return false;
    if (!['github.com', 'www.github.com'].includes(parsed.hostname.toLowerCase())) return false;
    const parts = parsed.pathname.replace(/\.git$/i, '').split('/').filter(Boolean);
    return parts.length >= 2;
  } catch {
    return false;
  }
};

const isGithubScanTarget = (commitInfo, targetLabel) => {
  if (commitInfo && (commitInfo.sha || commitInfo.short_sha || commitInfo.html_url)) {
    return true;
  }
  const cleanTarget = String(targetLabel || '').trim();
  return (
    /^https?:\/\/(www\.)?github\.com\//i.test(cleanTarget) ||
    /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@.+/.test(cleanTarget)
  );
};

const parseResponseSafely = async (response) => {
  const text = await response.text();
  try {
    return JSON.parse(text);
  } catch {
    return { message: text || 'Terjadi kesalahan pada server.' };
  }
};

const evaluateClientGateFallback = (reportText, commitInfo) => {
  const text = String(reportText || '');
  const hasCritical = /\bcritical\b/i.test(text);
  const hasHigh = /\bhigh\b/i.test(text);
  const hasMedium = /\bmedium\b/i.test(text);
  const hasVulnKeyword =
    /\b(rentan|vulnerable|vulnerability|exploit|rce|sqli|sql injection|xss|csrf|ssrf|idor|auth bypass)\b/i.test(
      text
    );

  const commitSuffix = commitInfo?.short_sha
    ? ` pada commit ${commitInfo.short_sha} (${commitInfo.branch || 'main'})`
    : '';

  if (hasCritical || hasHigh) {
    return {
      gate: 'BLOCK',
      warning_message: `PERINGATAN KERAS PRE-DEPLOY: Terdeteksi celah berisiko tinggi/kritis${commitSuffix}. Segera ganti atau perbaiki kode sebelum deploy ke produksi!`,
    };
  }
  if (hasMedium || hasVulnKeyword) {
    return {
      gate: 'WARN',
      warning_message: `PERINGATAN PRE-DEPLOY: Ditemukan potensi celah keamanan${commitSuffix}. Tinjau dan perbaiki kode berisiko sebelum melanjutkan deploy ke produksi.`,
    };
  }
  return {
    gate: 'PASS',
    warning_message: `GATE PASSED: Tidak ditemukan celah kritis/tinggi${commitSuffix}. Kode siap untuk proses deploy lanjutan.`,
  };
};

function App() {
  const [inputMode, setInputMode] = useState('zip');
  const [githubUrl, setGithubUrl] = useState('');
  const [githubBranch, setGithubBranch] = useState('main');
  const [selectedFile, setSelectedFile] = useState(null);
  const [activeTargetName, setActiveTargetName] = useState('');
  const [report, setReport] = useState(() => getReadyMessage('zip'));
  const [statusMessage, setStatusMessage] = useState('AI AGENT MENGEVALUASI AST & KODE...');
  const [loading, setLoading] = useState(false);
  const [hasCompletedReport, setHasCompletedReport] = useState(false);
  const [gateInfo, setGateInfo] = useState(null);
  const [commitMeta, setCommitMeta] = useState(null);
  const [historyList, setHistoryList] = useState([]);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [selectedJobId, setSelectedJobId] = useState(null);
  const [rawView, setRawView] = useState(false);
  const pollIntervalRef = useRef(null);
  const fileInputRef = useRef(null);

  const fetchHistory = async () => {
    setLoadingHistory(true);
    try {
      const res = await fetch(`${API_BASE}/api/history`);
      if (res.ok) {
        const data = await res.json();
        setHistoryList(Array.isArray(data.history) ? data.history : []);
      }
    } catch (err) {
      console.error('Gagal memuat riwayat:', err);
    } finally {
      setLoadingHistory(false);
    }
  };

  useEffect(() => {
    fetchHistory();
    return () => {
      if (pollIntervalRef.current) {
        clearInterval(pollIntervalRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!loading && !hasCompletedReport && !selectedJobId) {
      setReport(getReadyMessage(inputMode));
    }
  }, [inputMode, loading, hasCompletedReport, selectedJobId]);

  const resetReportState = () => {
    setSelectedJobId(null);
    setActiveTargetName('');
    setHasCompletedReport(false);
    setGateInfo(null);
    setCommitMeta(null);
    setReport(getReadyMessage(inputMode));
  };

  const handleSwitchMode = (nextMode) => {
    if (loading || nextMode === inputMode) return;
    setInputMode(nextMode);
    if (nextMode === 'github') {
      setSelectedFile(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  };

  const handleSelectHistory = async (item) => {
    if (loading) return;
    const itemTarget = item.target || 'Source Code';
    const itemCommit = item.commit || null;
    const isItemGithub = isGithubScanTarget(itemCommit, itemTarget);

    setSelectedJobId(item.job_id);
    setActiveTargetName(itemTarget);
    setCommitMeta(isItemGithub ? itemCommit : null);

    if (item.status !== 'completed') {
      setHasCompletedReport(false);
      setGateInfo(null);
      setReport(
        `- **Target:** ${itemTarget}\n- **Status:** \`${item.status.toUpperCase()}\`\n- **Pesan:** ${item.message || '-'}`
      );
      return;
    }

    try {
      const res = await fetch(`${API_BASE}/api/history/${item.job_id}`);
      if (!res.ok) return;
      const detail = await res.json();
      const resolvedCommit = detail.commit || itemCommit || null;
      const resolvedTarget = detail.target || itemTarget;
      const resolvedIsGithub = isGithubScanTarget(resolvedCommit, resolvedTarget);

      setActiveTargetName(resolvedTarget);
      setCommitMeta(resolvedIsGithub ? resolvedCommit : null);

      if (detail.report) {
        setReport(detail.report);
        setHasCompletedReport(true);
        setGateInfo(
          resolvedIsGithub
            ? detail.gate_info || evaluateClientGateFallback(detail.report, resolvedCommit)
            : null
        );
      } else {
        setGateInfo(null);
      }
    } catch (err) {
      console.error('Gagal memuat detail laporan:', err);
    }
  };

  const handleDeleteHistory = async (e, item) => {
    e.stopPropagation();
    if (loading) return;
    if (!window.confirm(`Hapus riwayat pemindaian untuk "${item.target}"?`)) return;

    try {
      const res = await fetch(`${API_BASE}/api/history/${item.job_id}`, { method: 'DELETE' });
      if (!res.ok) return;
      setHistoryList((prev) => prev.filter((row) => row.job_id !== item.job_id));
      if (selectedJobId === item.job_id) {
        resetReportState();
      }
    } catch (err) {
      console.error('Gagal menghapus riwayat:', err);
    }
  };

  const handleClearAllHistory = async () => {
    if (loading || historyList.length === 0) return;
    if (!window.confirm('Hapus SEMUA riwayat pemindaian di SQLite?')) return;

    try {
      const res = await fetch(`${API_BASE}/api/history`, { method: 'DELETE' });
      if (!res.ok) return;
      setHistoryList([]);
      resetReportState();
    } catch (err) {
      console.error('Gagal mengosongkan riwayat:', err);
    }
  };

  const handleFileChange = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.zip')) {
      alert('Harap unggah file dengan format .zip!');
      setSelectedFile(null);
      e.target.value = '';
      return;
    }
    setSelectedFile(file);
  };

  const attachJobPolling = (data, isGithubRun = false, initialCommit = null) => {
    let latestCommit = isGithubRun ? data.commit || initialCommit || null : null;
    setSelectedJobId(data.job_id);
    setCommitMeta(latestCommit);
    setGateInfo(null);
    setStatusMessage(data.message || 'Tugas masuk antrean latar belakang...');
    fetchHistory();

    pollIntervalRef.current = pollJobStatus(
      data.job_id,
      (statusData) => {
        if (isGithubRun && statusData.commit) {
          latestCommit = statusData.commit;
          setCommitMeta(statusData.commit);
        }
        if (statusData.message) {
          setStatusMessage(statusData.message);
        }
      },
      (finalReport) => {
        pollIntervalRef.current = null;
        setReport(finalReport);
        setHasCompletedReport(Boolean(finalReport));
        setGateInfo(
          isGithubRun ? evaluateClientGateFallback(finalReport, latestCommit) : null
        );
        setLoading(false);
        fetchHistory();
      },
      (errorMsg) => {
        pollIntervalRef.current = null;
        setReport('[-] **ERROR:** ' + errorMsg);
        setGateInfo(null);
        setLoading(false);
        fetchHistory();
      }
    );
  };

  const handleAnalyze = async () => {
    if (inputMode === 'zip' && !selectedFile) {
      alert('Pilih file ZIP terlebih dahulu!');
      return;
    }

    const cleanGithubUrl = githubUrl.trim();
    const cleanBranch = githubBranch.trim() || 'main';

    if (inputMode === 'github' && !isValidGithubUrl(cleanGithubUrl)) {
      alert('Masukkan URL repositori GitHub yang valid (contoh: https://github.com/owner/repo)!');
      return;
    }

    if (pollIntervalRef.current) {
      clearInterval(pollIntervalRef.current);
      pollIntervalRef.current = null;
    }

    const isGithubRun = inputMode === 'github';

    setLoading(true);
    setHasCompletedReport(false);
    setGateInfo(null);
    setCommitMeta(null);

    const normalizedRepoUrl = cleanGithubUrl.replace(/\.git$/i, '').replace(/\/+$/, '');
    const targetLabel = !isGithubRun
      ? selectedFile.name
      : `${normalizedRepoUrl}@${cleanBranch}`;

    setActiveTargetName(targetLabel);
    setStatusMessage(
      !isGithubRun
        ? 'Mengunggah arsip dan mengirim tugas ke antrean...'
        : 'Menghubungi GitHub & mengecek commit terakhir...'
    );
    setReport(
      !isGithubRun
        ? '>> Mengunggah dan mengekstrak arsip...\n\nMemindai pola kerentanan kode.'
        : `>> Mengambil snapshot commit terakhir dari \`${normalizedRepoUrl}\` (branch \`${cleanBranch}\`)...\n\nMenyiapkan analisis keamanan AI.`
    );

    try {
      let response;
      if (!isGithubRun) {
        const formData = new FormData();
        formData.append('file', selectedFile);
        response = await fetch(`${API_BASE}/api/analyze`, {
          method: 'POST',
          body: formData,
        });
      } else {
        response = await fetch(`${API_BASE}/api/analyze/github`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            repo_url: normalizedRepoUrl,
            branch: cleanBranch,
          }),
        });
      }

      const data = await parseResponseSafely(response);

      if (!response.ok) {
        setReport('[-] **ERROR:** ' + (data.message || data.error || 'Terjadi kesalahan pada server.'));
        setLoading(false);
        fetchHistory();
        return;
      }

      if (isGithubRun && data.commit) {
        setCommitMeta(data.commit);
      }

      if (response.status === 202 && data.job_id) {
        attachJobPolling(data, isGithubRun, isGithubRun ? data.commit || null : null);
      } else {
        const finalReport = data.report || '';
        const resolvedCommit = isGithubRun ? data.commit || null : null;
        setReport(finalReport);
        setHasCompletedReport(Boolean(finalReport));
        setGateInfo(
          isGithubRun
            ? data.gate_info || (finalReport ? evaluateClientGateFallback(finalReport, resolvedCommit) : null)
            : null
        );
        setLoading(false);
        fetchHistory();
      }
    } catch (err) {
      setReport('[-] **KONEKSI GAGAL:** ' + err.message + '\n\nPastikan server Flask backend sudah berjalan.');
      setLoading(false);
    }
  };

  const canSubmit = inputMode === 'zip' ? Boolean(selectedFile) : Boolean(githubUrl.trim());
  const actionDisabled = loading || !canSubmit;
  const exportDisabled = loading || !hasCompletedReport;
  const isGithubContext = isGithubScanTarget(commitMeta, activeTargetName);
  const gateLevel = String(gateInfo?.gate || '').toLowerCase();
  const showGateBanner =
    hasCompletedReport &&
    !loading &&
    isGithubContext &&
    Boolean(gateInfo);

  return (
    <div className="sast-page">
      <header className="sast-header">
        <div>
          <h1 className="sast-brand-title">🛡️ SAST-AGENTIC</h1>
          <p className="sast-brand-subtitle">
            Autonomous White-Box Penetration Testing & AI Code Review System
          </p>
        </div>

        <div className="sast-header-actions">
          <button
            type="button"
            onClick={() => downloadMarkdownReport({ report, activeTargetName, selectedFile })}
            disabled={exportDisabled}
            title={
              exportDisabled
                ? 'Selesaikan analisis terlebih dahulu untuk mengunduh laporan'
                : 'Unduh laporan dalam format Markdown (.md)'
            }
            className="sast-btn-export"
          >
            ⬇ .MD
          </button>

          <button
            type="button"
            onClick={() => exportPdfReport({ report, activeTargetName, selectedFile })}
            disabled={exportDisabled}
            title={
              exportDisabled
                ? 'Selesaikan analisis terlebih dahulu untuk mengekspor PDF'
                : 'Ekspor laporan ke format PDF'
            }
            className="sast-btn-export"
          >
            ⬇ .PDF
          </button>

          <span className="sast-status-dot" />
          <span className="sast-status-badge">AGENT ACTIVE : ONLINE</span>
        </div>
      </header>

      <div className="sast-main-grid">
        <div className="sast-card">
          <h2 className="sast-section-heading">
            {inputMode === 'zip' ? '[+] TARGET SOURCE CODE UPLOAD' : '[+] INPUT URL GITHUB (CI/CD)'}
          </h2>

          <div className="sast-mode-switch" role="tablist" aria-label="Pilih mode input target">
            <button
              type="button"
              role="tab"
              aria-selected={inputMode === 'zip'}
              disabled={loading}
              onClick={() => handleSwitchMode('zip')}
              className={`sast-mode-btn ${inputMode === 'zip' ? 'active' : ''}`}
            >
              UPLOAD SOURCE (.ZIP)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={inputMode === 'github'}
              disabled={loading}
              onClick={() => handleSwitchMode('github')}
              className={`sast-mode-btn ${inputMode === 'github' ? 'active' : ''}`}
            >
              GITHUB URL (CI/CD)
            </button>
          </div>

          {inputMode === 'zip' ? (
            <>
              <div className="sast-dropzone">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".zip"
                  onChange={handleFileChange}
                  className="sast-file-input"
                />
                <p className="sast-file-hint">Format didukung: Arsip .ZIP (PHP, JS, Python, dll)</p>
              </div>

              {selectedFile && (
                <div className="sast-selected-file">
                  <span>
                    Target: <b>{selectedFile.name}</b>
                  </span>
                  <span style={{ fontSize: '10px', opacity: 0.8 }}>
                    ({(selectedFile.size / 1024).toFixed(2)} KB)
                  </span>
                </div>
              )}
            </>
          ) : (
            <div className="sast-github-box">
              <div className="sast-field-group">
                <label htmlFor="github-repo-url" className="sast-field-label">
                  URL REPOSITORY GITHUB
                </label>
                <input
                  id="github-repo-url"
                  type="url"
                  value={githubUrl}
                  onChange={(e) => setGithubUrl(e.target.value)}
                  disabled={loading}
                  placeholder="https://github.com/owner/nama-repo"
                  className="sast-text-input"
                />
              </div>

              <div className="sast-field-group">
                <label htmlFor="github-branch-input" className="sast-field-label">
                  BRANCH TARGET (OPSIONAL)
                </label>
                <input
                  id="github-branch-input"
                  type="text"
                  value={githubBranch}
                  onChange={(e) => setGithubBranch(e.target.value)}
                  disabled={loading}
                  placeholder="main"
                  className="sast-text-input"
                />
              </div>

              <p className="sast-github-hint">
                Sistem akan mengecek commit terakhir pada repository dan memberi peringatan bila ada kode berisiko sebelum deploy ke produksi.
              </p>
            </div>
          )}

          <button
            type="button"
            onClick={handleAnalyze}
            disabled={actionDisabled}
            className="sast-btn-analyze"
          >
            {loading
              ? 'SEDANG MEMINDAI KODE (AI AGENT)...'
              : inputMode === 'zip'
                ? 'JALANKAN ANALISIS KERENTANAN'
                : 'CEK COMMIT TERAKHIR & ANALISIS'}
          </button>

          <ScanHistoryPanel
            historyList={historyList}
            loading={loading}
            loadingHistory={loadingHistory}
            selectedJobId={selectedJobId}
            onRefresh={fetchHistory}
            onClearAll={handleClearAllHistory}
            onSelectItem={handleSelectHistory}
            onDeleteItem={handleDeleteHistory}
          />
        </div>

        <div className="sast-card">
          <div className="sast-output-header">
            <h2 className="sast-section-heading sast-output-title">
              [?] AUDIT REPORT & VULNERABILITY FINDINGS
            </h2>
            <div className="sast-output-controls">
              <button
                type="button"
                onClick={() => setRawView((prev) => !prev)}
                className={`sast-btn-toggle-view ${rawView ? 'active' : ''}`}
              >
                {rawView ? 'MARKDOWN VIEW' : 'RAW TEXT'}
              </button>
              <span className="sast-terminal-tag">OUTPUT TERMINAL</span>
            </div>
          </div>

          {showGateBanner && (
            <div className={`sast-gate-banner ${gateLevel}`}>
              <div className="sast-gate-header">
                <span>
                  {gateInfo.gate === 'BLOCK'
                    ? 'DEPLOYMENT GATE : BLOCKED'
                    : gateInfo.gate === 'WARN'
                      ? 'DEPLOYMENT GATE : WARNING '
                      : 'DEPLOYMENT GATE : PASSED'}
                </span>
                {commitMeta?.short_sha && (
                  <span className="sast-gate-commit">
                    COMMIT {commitMeta.short_sha} ({commitMeta.branch || 'main'})
                  </span>
                )}
              </div>
              <p className="sast-gate-desc">{gateInfo.warning_message}</p>
              {commitMeta?.message && (
                <p className="sast-gate-commit" style={{ marginTop: '4px' }}>
                  Pesan commit: &quot;{commitMeta.message}&quot; — {commitMeta.author || ''}
                </p>
              )}
            </div>
          )}

          <div className="sast-terminal-box">
            {loading ? (
              <div className="sast-loader-box">
                <div className="sast-spinner" />
                <p className="sast-loader-text">{statusMessage}</p>
              </div>
            ) : rawView ? (
              <pre className="sast-raw-pre">{report}</pre>
            ) : (
              <MarkdownRenderer content={report} />
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export default App;