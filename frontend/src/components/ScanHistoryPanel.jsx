import React from 'react';

const KNOWN_STATUSES = new Set(['completed', 'failed', 'pending', 'queued', 'processing']);

export default function ScanHistoryPanel({
    historyList,
    loading,
    loadingHistory,
    selectedJobId,
    onRefresh,
    onClearAll,
    onSelectItem,
    onDeleteItem,
}) {
    return (
        <div className="sast-history-wrapper">
            <div className="sast-history-header">
                <h3 className="sast-history-title">SCAN HISTORY</h3>
                <div className="sast-history-actions">
                    <button
                        type="button"
                        onClick={onRefresh}
                        disabled={loadingHistory}
                        className="sast-btn-refresh"
                    >
                        {loadingHistory ? '...' : '↻ REFRESH'}
                    </button>
                    <button
                        type="button"
                        onClick={onClearAll}
                        disabled={loading || historyList.length === 0}
                        title="Hapus semua riwayat"
                        className="sast-btn-clear"
                    >
                        🗑 CLEAR
                    </button>
                </div>
            </div>

            <div className="sast-history-list">
                {historyList.length === 0 ? (
                    <div className="sast-history-empty">
                        Belum ada riwayat pemindaian tersimpan disini.
                    </div>
                ) : (
                    historyList.map((item) => {
                        const isSelected = item.job_id === selectedJobId;
                        const normalizedStatus = String(item.status || '').toLowerCase();
                        const statusClass = KNOWN_STATUSES.has(normalizedStatus) ? normalizedStatus : 'pending';

                        const itemClasses = [
                            'sast-history-item',
                            isSelected ? 'selected' : '',
                            loading ? 'disabled' : '',
                        ]
                            .filter(Boolean)
                            .join(' ');

                        return (
                            <div
                                key={item.job_id}
                                onClick={() => onSelectItem(item)}
                                className={itemClasses}
                            >
                                <div className="sast-history-item-top">
                                    <strong className="sast-history-target">{item.target}</strong>
                                    <div className="sast-history-right">
                                        <span className={`sast-history-status ${statusClass}`}>
                                            {item.status}
                                        </span>
                                        <button
                                            type="button"
                                            onClick={(e) => onDeleteItem(e, item)}
                                            disabled={loading}
                                            title="Hapus riwayat ini"
                                            className="sast-btn-delete-item"
                                        >
                                            🗑
                                        </button>
                                    </div>
                                </div>
                                <div className="sast-history-meta">
                                    <span>{item.created_at}</span>
                                    <span>{item.scanned_files ?? 0} file</span>
                                </div>
                            </div>
                        );
                    })
                )}
            </div>
        </div>
    );
}