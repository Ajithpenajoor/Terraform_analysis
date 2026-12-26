import React from 'react';
import { AlertTriangleIcon, AnalyticsIcon, FileTextIcon } from './icons';

export default function StatSummary({ findings = [] }) {
  const totalFindings = findings.length;

  const criticalHighCount = findings.filter((f) => {
    const tier = f.ai_prediction?.predicted_tier || '';
    return tier === 'CRITICAL' || tier === 'HIGH';
  }).length;

  const elevatedCount = findings.filter((f) => {
    return f.ai_prediction?.severity_shift === 'ELEVATED';
  }).length;

  const demotedCount = findings.filter((f) => {
    return f.ai_prediction?.severity_shift === 'DEMOTED';
  }).length;

  const avgScore = totalFindings > 0
    ? (findings.reduce((acc, f) => acc + (f.ai_prediction?.ranking_score || 0), 0) / totalFindings).toFixed(1)
    : '0.0';

  const scoreNum = parseFloat(avgScore);

  return (
    <div className="kpi-strip">
      {/* 1. Base Static Scanner Count */}
      <div className="kpi-card">
        <div className="kpi-header">
          <span className="kpi-label">Total Findings</span>
          <FileTextIcon size={14} className="text-secondary" />
        </div>
        <div className="kpi-value">{totalFindings}</div>
        <div className="kpi-desc">Checkov static violations detected</div>
      </div>

      {/* 2. Urgent Risk Focus (Critical & High) */}
      <div className={`kpi-card ${criticalHighCount > 0 ? 'urgent' : ''}`}>
        <div className="kpi-header">
          <span className="kpi-label" style={{ color: criticalHighCount > 0 ? 'var(--tier-critical)' : 'var(--text-secondary)' }}>
            Critical & High
          </span>
          <AlertTriangleIcon
            size={14}
            style={{ color: criticalHighCount > 0 ? 'var(--tier-critical)' : 'var(--text-muted)' }}
          />
        </div>
        <div
          className="kpi-value"
          style={{ color: criticalHighCount > 0 ? 'var(--tier-critical)' : 'var(--text-primary)' }}
        >
          {criticalHighCount}
        </div>
        <div className="kpi-desc">
          {criticalHighCount > 0 ? 'Requires immediate remediation triage' : 'No critical or high findings in queue'}
        </div>
      </div>

      {/* 3. Contextual Shifts (Elevated & Dampened) */}
      <div className="kpi-card">
        <div className="kpi-header">
          <span className="kpi-label">Contextual Dynamics</span>
          <span style={{ fontSize: '10px', color: 'var(--text-muted)' }}>AI Re-ranking</span>
        </div>
        <div className="kpi-shift-group">
          <div className="kpi-shift-cell">
            <div className="kpi-shift-label" style={{ color: 'var(--shift-elevated)' }}>
              <span>↑ Elevated</span>
              <span style={{ fontSize: '10px' }}>prod / exposure</span>
            </div>
            <div className="kpi-shift-num" style={{ color: 'var(--shift-elevated)' }}>
              {elevatedCount}
            </div>
          </div>

          <div className="kpi-shift-cell">
            <div className="kpi-shift-label" style={{ color: 'var(--shift-demoted)' }}>
              <span>↓ Dampened</span>
              <span style={{ fontSize: '10px' }}>dev / sandbox</span>
            </div>
            <div className="kpi-shift-num" style={{ color: 'var(--shift-demoted)' }}>
              {demotedCount}
            </div>
          </div>
        </div>
        <div className="kpi-desc">Findings reprioritized vs original SAST baseline</div>
      </div>

      {/* 4. Mean Priority Index (0 - 100) */}
      <div className="kpi-card">
        <div className="kpi-header">
          <span className="kpi-label">Mean Priority Index</span>
          <AnalyticsIcon size={14} className="text-secondary" />
        </div>
        <div style={{ display: 'flex', alignItems: 'baseline', gap: '0.4rem' }}>
          <span className="kpi-value">{avgScore}</span>
          <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontFamily: 'monospace' }}>/ 100</span>
        </div>
        <div style={{ marginTop: '0.35rem' }}>
          <div className="meter-track" style={{ height: '4px' }}>
            <div
              className="meter-fill"
              style={{
                width: `${Math.min(100, Math.max(0, scoreNum))}%`,
                backgroundColor: scoreNum >= 75 ? 'var(--tier-critical)' : scoreNum >= 50 ? 'var(--tier-high)' : scoreNum >= 25 ? 'var(--tier-medium)' : 'var(--tier-low)',
              }}
            />
          </div>
        </div>
        <div className="kpi-desc">Queue severity expectation</div>
      </div>
    </div>
  );
}
