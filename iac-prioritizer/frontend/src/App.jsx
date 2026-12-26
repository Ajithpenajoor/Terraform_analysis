import React, { useState, useEffect } from 'react';
import Header from './components/Header';
import StatSummary from './components/StatSummary';
import ScanLauncher from './components/ScanLauncher';
import FindingsTable from './components/FindingsTable';
import ResearchCharts from './components/ResearchCharts';
import SimulationModal from './components/SimulationModal';
import { SearchIcon, AnalyticsIcon, HistoryIcon, AlertTriangleIcon } from './components/icons';
import api from './services/api';

// Helper to format long target path into concise readable string
function formatTargetPath(path) {
  if (!path) return 'N/A';
  // If it's a known short alias
  if (path === 'insecure' || path === 'secure') {
    return path === 'insecure' ? 'Insecure Configuration Testbed' : 'Hardened Configuration Testbed';
  }
  // If it's a long path, extract the last 2 segments (e.g. "insecure/s3_public_access.tf")
  const parts = path.replace(/\\/g, '/').split('/');
  if (parts.length > 2) {
    return parts.slice(-2).join('/');
  }
  return path;
}

export default function App() {
  const [activeTab, setActiveTab] = useState('triage');
  const [health, setHealth] = useState(null);
  const [modelInfo, setModelInfo] = useState(null);
  const [currentScan, setCurrentScan] = useState(null);
  const [scansList, setScansList] = useState([]);
  const [isScanning, setIsScanning] = useState(false);
  const [errorMessage, setErrorMessage] = useState(null);
  const [simulationItem, setSimulationItem] = useState(null);

  // Fetch initial health, model metrics, and scan history
  useEffect(() => {
    async function loadInitialData() {
      try {
        const h = await api.getHealth();
        setHealth(h);
      } catch (err) {
        console.warn('Backend offline:', err);
      }

      try {
        const m = await api.getModelMetrics();
        setModelInfo(m);
      } catch (err) {
        console.warn('Model metrics unavailable:', err);
      }

      try {
        const list = await api.getScans(20);
        setScansList(list);
        if (list.length > 0) {
          // Auto-load most recent scan details
          const recentDetails = await api.getScanDetails(list[0].scan_id);
          setCurrentScan(recentDetails);
        }
      } catch (err) {
        console.warn('Scan history unavailable:', err);
      }
    }

    loadInitialData();
  }, []);

  // Trigger a scan
  const handleTriggerScan = async (payload) => {
    setIsScanning(true);
    setErrorMessage(null);
    try {
      const scanResult = await api.triggerScan(payload);
      setCurrentScan(scanResult);

      // Refresh scans history
      const list = await api.getScans(20);
      setScansList(list);
    } catch (err) {
      setErrorMessage(err.message || 'Scan execution failed');
    } finally {
      setIsScanning(false);
    }
  };

  // Select historical scan
  const handleSelectHistoricalScan = async (scanId) => {
    try {
      const details = await api.getScanDetails(scanId);
      setCurrentScan(details);
      setActiveTab('triage');
    } catch (err) {
      setErrorMessage(`Failed to load scan ${scanId}`);
    }
  };

  const findings = currentScan?.findings || [];

  return (
    <div className="app-container">
      {/* 1. Compact Header */}
      <Header health={health} modelInfo={modelInfo?.model_metadata} />

      {/* 2. Dark Navy Navigation with Subtle Active Indicator */}
      <nav className="nav-bar">
        <button
          type="button"
          className={`nav-tab-btn ${activeTab === 'triage' ? 'active' : ''}`}
          onClick={() => setActiveTab('triage')}
        >
          <SearchIcon size={13} />
          <span>Live Triage & Scan</span>
        </button>

        <button
          type="button"
          className={`nav-tab-btn ${activeTab === 'analytics' ? 'active' : ''}`}
          onClick={() => setActiveTab('analytics')}
        >
          <AnalyticsIcon size={13} />
          <span>Research Analytics & Benchmarks</span>
        </button>

        <button
          type="button"
          className={`nav-tab-btn ${activeTab === 'history' ? 'active' : ''}`}
          onClick={() => setActiveTab('history')}
        >
          <HistoryIcon size={13} />
          <span>Scan History ({scansList.length})</span>
        </button>
      </nav>

      {/* 3. Main Workspace */}
      <main className="main-content">
        {errorMessage && (
          <div style={{
            backgroundColor: 'rgba(239, 68, 68, 0.1)',
            border: '1px solid rgba(239, 68, 68, 0.35)',
            color: '#fca5a5',
            padding: '0.75rem 1rem',
            borderRadius: '5px',
            marginBottom: '1rem',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            fontSize: '0.78rem'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
              <AlertTriangleIcon size={15} style={{ color: '#ef4444' }} />
              <strong>Error:</strong> {errorMessage}
            </div>
            <button
              type="button"
              className="btn-secondary"
              style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
              onClick={() => setErrorMessage(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Dynamic Statistics Bar with Asymmetric Hierarchy */}
        <StatSummary findings={findings} />

        {/* Tab 1: Live Triage & Scan */}
        {activeTab === 'triage' && (
          <>
            <ScanLauncher onScan={handleTriggerScan} isScanning={isScanning} />

            {/* Compact Scan Metadata Ribbon */}
            {currentScan && (
              <div className="scan-meta-ribbon">
                <div className="meta-item">
                  <span className="meta-label">Active Target:</span>
                  <span
                    className="meta-val"
                    title={currentScan.target_path}
                    style={{ color: 'var(--text-link)', cursor: 'default' }}
                  >
                    {formatTargetPath(currentScan.target_path)}
                  </span>
                </div>

                <div className="meta-item">
                  <span className="meta-label">Engine Status:</span>
                  <span className="meta-status-pill">
                    ● {currentScan.status}
                  </span>
                </div>

                <div className="meta-item">
                  <span className="meta-label">Duration:</span>
                  <span className="meta-val">
                    {currentScan.scan_duration_seconds ? `${currentScan.scan_duration_seconds.toFixed(2)}s` : '0.00s'}
                  </span>
                </div>

                <div className="meta-item">
                  <span className="meta-label">Scan ID:</span>
                  <span className="meta-val" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                    #{currentScan.scan_id ? currentScan.scan_id.substring(0, 8) : 'N/A'}
                  </span>
                </div>

                <div className="meta-item">
                  <span className="meta-label">Violations:</span>
                  <span className="meta-val" style={{ fontWeight: 600 }}>
                    {findings.length}
                  </span>
                </div>
              </div>
            )}

            <FindingsTable
              findings={findings}
              onSimulate={(item) => setSimulationItem(item)}
            />
          </>
        )}

        {/* Tab 2: Research Analytics & Benchmarks */}
        {activeTab === 'analytics' && (
          <ResearchCharts
            findings={findings}
            metricsData={modelInfo}
          />
        )}

        {/* Tab 3: Historical Scans (SQLite audit log) */}
        {activeTab === 'history' && (
          <div className="panel">
            <div className="panel-header">
              <div>
                <div className="panel-title">
                  <HistoryIcon size={14} />
                  <span>SQLite Scan Execution Records</span>
                </div>
                <div className="panel-subtitle">
                  Audited record of local Checkov executions and XGBoost inference runs
                </div>
              </div>
            </div>

            {scansList.length === 0 ? (
              <div style={{ color: 'var(--text-muted)', padding: '2.5rem', textAlign: 'center' }}>
                No scan history records found in SQLite database.
              </div>
            ) : (
              <div className="triage-table-wrapper">
                <table className="triage-table">
                  <thead>
                    <tr>
                      <th>Timestamp (UTC)</th>
                      <th>Target Path</th>
                      <th>Status</th>
                      <th>Findings</th>
                      <th>Duration</th>
                      <th>Scan ID</th>
                      <th style={{ textAlign: 'center' }}>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scansList.map((s) => (
                      <tr key={s.scan_id} className="triage-row">
                        <td style={{ color: 'var(--text-secondary)' }}>
                          {new Date(s.created_at || s.timestamp).toLocaleString()}
                        </td>
                        <td>
                          <code title={s.target_path} style={{ color: 'var(--text-link)', fontSize: '11px' }}>
                            {formatTargetPath(s.target_path)}
                          </code>
                        </td>
                        <td>
                          <span className="meta-status-pill">
                            {s.status}
                          </span>
                        </td>
                        <td>
                          <strong style={{ color: 'var(--text-primary)' }}>{s.failed_count ?? s.finding_count ?? 0}</strong>
                        </td>
                        <td style={{ color: 'var(--text-secondary)' }}>
                          {s.scan_duration_seconds ? `${s.scan_duration_seconds.toFixed(2)}s` : 'N/A'}
                        </td>
                        <td>
                          <code style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                            {s.scan_id ? s.scan_id.substring(0, 8) : 'N/A'}...
                          </code>
                        </td>
                        <td style={{ textAlign: 'center' }}>
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ padding: '0.2rem 0.5rem', fontSize: '11px' }}
                            onClick={() => handleSelectHistoricalScan(s.scan_id)}
                          >
                            Load Triage
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </main>

      {/* Interactive What-If Simulation Modal */}
      {simulationItem && (
        <SimulationModal
          item={simulationItem}
          onClose={() => setSimulationItem(null)}
        />
      )}
    </div>
  );
}
