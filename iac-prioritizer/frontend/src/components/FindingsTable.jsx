import React, { useState, useMemo } from 'react';
import {
  SearchIcon,
  ChevronRightIcon,
  ChevronDownIcon,
  ExternalLinkIcon,
  CodeIcon,
  SlidersIcon,
  FileTextIcon,
  AnalyticsIcon,
} from './icons';

const TIER_METER_COLORS = {
  CRITICAL: 'var(--tier-critical)',
  HIGH: 'var(--tier-high)',
  MEDIUM: 'var(--tier-medium)',
  LOW: 'var(--tier-low)',
  UNKNOWN: 'var(--text-muted)',
};

export default function FindingsTable({ findings = [], onSimulate }) {
  const [searchTerm, setSearchTerm] = useState('');
  const [tierFilter, setTierFilter] = useState('ALL');
  const [shiftFilter, setShiftFilter] = useState('ALL');
  const [expandedId, setExpandedId] = useState(null);

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      const real = f.real_checkov_finding || {};
      const ai = f.ai_prediction || {};
      const query = searchTerm.toLowerCase();

      const matchesSearch =
        !searchTerm ||
        real.check_id?.toLowerCase().includes(query) ||
        real.title?.toLowerCase().includes(query) ||
        real.resource_id?.toLowerCase().includes(query) ||
        real.file_path?.toLowerCase().includes(query);

      const matchesTier =
        tierFilter === 'ALL' || ai.predicted_tier === tierFilter;

      const matchesShift =
        shiftFilter === 'ALL' || ai.severity_shift === shiftFilter;

      return matchesSearch && matchesTier && matchesShift;
    });
  }, [findings, searchTerm, tierFilter, shiftFilter]);

  const toggleExpand = (id) => {
    setExpandedId(expandedId === id ? null : id);
  };

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <div className="panel-title">
            <span>Prioritized Security Findings ({filteredFindings.length} of {findings.length})</span>
          </div>
          <div className="panel-subtitle">
            Ranked by XGBoost risk inference score incorporating environmental posture
          </div>
        </div>

        {findings.length > 0 && (
          <button
            type="button"
            className="btn-secondary"
            onClick={() => {
              setSearchTerm('');
              setTierFilter('ALL');
              setShiftFilter('ALL');
            }}
            title="Clear all active filters"
          >
            Reset Filters
          </button>
        )}
      </div>

      <div className="table-toolbar">
        <div className="filter-group">
          <div className="search-box">
            <span className="search-icon">
              <SearchIcon size={13} />
            </span>
            <input
              type="text"
              className="filter-input"
              style={{ paddingLeft: '26px', minWidth: '260px' }}
              placeholder="Search check ID, resource, or file path..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </div>

          <select
            className="filter-select"
            value={tierFilter}
            onChange={(e) => setTierFilter(e.target.value)}
          >
            <option value="ALL">All Risk Tiers</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <select
            className="filter-select"
            value={shiftFilter}
            onChange={(e) => setShiftFilter(e.target.value)}
          >
            <option value="ALL">All Shift Types</option>
            <option value="ELEVATED">↑ Elevated (+)</option>
            <option value="DEMOTED">↓ Demoted (-)</option>
            <option value="CONCORDANT">= Concordant</option>
          </select>
        </div>
      </div>

      {filteredFindings.length === 0 ? (
        <div style={{ padding: '2.5rem', textAlign: 'center', color: 'var(--text-muted)' }}>
          No findings matched the selected criteria.
        </div>
      ) : (
        <div className="triage-table-wrapper">
          <table className="triage-table">
            <thead>
              <tr>
                <th style={{ width: '28px' }} />
                <th style={{ width: '120px' }}>AI Priority</th>
                <th style={{ width: '140px' }}>Triage Score</th>
                <th>Violation & Target Resource</th>
                <th style={{ width: '170px' }}>Checkov Base & Shift</th>
                <th style={{ width: '85px', textAlign: 'center' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {filteredFindings.map((item) => {
                const real = item.real_checkov_finding || {};
                const ai = item.ai_prediction || {};
                const ctx = item.simulated_context || {};
                const isExpanded = expandedId === item.finding_id;
                const score = ai.ranking_score !== undefined ? ai.ranking_score.toFixed(1) : '0.0';
                const tier = ai.predicted_tier || 'UNKNOWN';

                let shiftLabel = 'Unchanged';
                let shiftClass = 'shift-CONCORDANT';
                if (ai.severity_shift === 'ELEVATED') {
                  shiftLabel = '↑ Elevated';
                  shiftClass = 'shift-ELEVATED';
                } else if (ai.severity_shift === 'DEMOTED') {
                  shiftLabel = '↓ Demoted';
                  shiftClass = 'shift-DEMOTED';
                }

                // Shorten displayed file path
                const displayPath = real.file_path ? real.file_path.split(/[\\/]/).slice(-2).join('/') : 'unknown';

                return (
                  <React.Fragment key={item.finding_id}>
                    <tr
                      className={`triage-row ${isExpanded ? 'expanded' : ''}`}
                      onClick={() => toggleExpand(item.finding_id)}
                    >
                      <td style={{ color: 'var(--text-muted)', textAlign: 'center' }}>
                        {isExpanded ? <ChevronDownIcon size={13} /> : <ChevronRightIcon size={13} />}
                      </td>

                      <td>
                        <span className={`badge-tier ${tier}`}>
                          {tier}
                        </span>
                      </td>

                      <td>
                        <div className="meter-wrapper">
                          <span className="meter-score" style={{ color: TIER_METER_COLORS[tier] }}>
                            {score}
                          </span>
                          <div className="meter-track">
                            <div
                              className="meter-fill"
                              style={{
                                width: `${Math.min(100, Math.max(0, ai.ranking_score || 0))}%`,
                                backgroundColor: TIER_METER_COLORS[tier],
                              }}
                            />
                          </div>
                        </div>
                      </td>

                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', marginBottom: '0.15rem' }}>
                          <span style={{ fontWeight: 600, color: 'var(--text-primary)', fontFamily: 'JetBrains Mono, monospace' }}>
                            {real.check_id}
                          </span>
                          <span style={{ color: 'var(--text-muted)' }}>•</span>
                          <span style={{ color: 'var(--text-secondary)' }}>
                            {real.title}
                          </span>
                        </div>
                        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                          <code style={{ color: 'var(--text-link)', fontSize: '11px', background: 'var(--bg-inset)', padding: '0.1rem 0.35rem', borderRadius: '3px' }}>
                            {real.resource_id}
                          </code>
                          <span style={{ color: 'var(--text-muted)', fontSize: '11px' }} title={real.file_path}>
                            {displayPath}{real.line_range?.length === 2 ? `:${real.line_range[0]}` : ''}
                          </span>
                        </div>
                      </td>

                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                          <span className={`badge-tier ${real.base_severity || 'UNKNOWN'}`} style={{ fontSize: '10px' }}>
                            {real.base_severity || 'UNSPECIFIED'}
                          </span>
                          <span className={`badge-shift ${shiftClass}`}>
                            {shiftLabel}
                          </span>
                        </div>
                      </td>

                      <td style={{ textAlign: 'center' }}>
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ padding: '0.2rem 0.5rem', fontSize: '11px' }}
                          onClick={(e) => {
                            e.stopPropagation();
                            onSimulate(item);
                          }}
                          title="Simulate counterfactual posture adjustment"
                        >
                          Simulate
                        </button>
                      </td>
                    </tr>

                    {/* Expandable Accordion Row */}
                    {isExpanded && (
                      <tr className="inspection-row">
                        <td colSpan="6">
                          <div className="inspection-drawer">
                            {/* Box 1: Decision Rationale */}
                            <div className="evidence-box">
                              <div className="evidence-box-title">
                                <FileTextIcon size={12} />
                                <span>Triage Decision Rationale</span>
                              </div>
                              <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', lineHeight: '1.45' }}>
                                {ai.explanation || 'Finding prioritized based on static scanner severity and asset posture.'}
                              </p>
                              {real.guideline && (
                                <div style={{ marginTop: '0.5rem' }}>
                                  <a
                                    href={real.guideline}
                                    target="_blank"
                                    rel="noreferrer"
                                    style={{ fontSize: '0.72rem', color: 'var(--text-link)', textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: '0.25rem' }}
                                  >
                                    <span>Remediation Guideline</span>
                                    <ExternalLinkIcon size={11} />
                                  </a>
                                </div>
                              )}
                            </div>

                            {/* Box 2: Supporting Factors */}
                            <div className="evidence-box">
                              <div className="evidence-box-title">
                                <AnalyticsIcon size={12} />
                                <span>Model Attribution Factors</span>
                              </div>
                              {ai.supporting_factors && ai.supporting_factors.length > 0 ? (
                                <div>
                                  {ai.supporting_factors.map((factor, fIdx) => (
                                    <div key={fIdx} className={`attribution-pill factor-${factor.impact_level}`}>
                                      <strong>{factor.factor_name}:</strong> {factor.description}
                                    </div>
                                  ))}
                                </div>
                              ) : (
                                <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>No strong outliers</span>
                              )}
                            </div>

                            {/* Box 3: Probability Distribution */}
                            <div className="evidence-box">
                              <div className="evidence-box-title">
                                <AnalyticsIcon size={12} />
                                <span>Multi-Class Softmax Distribution</span>
                              </div>
                              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '0.3rem', textAlign: 'center' }}>
                                {['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((t) => {
                                  const probs = ai.tier_probabilities || ai.probabilities || {};
                                  const probVal = probs[t] !== undefined ? probs[t] : (probs[t.toLowerCase()] !== undefined ? probs[t.toLowerCase()] : 0);
                                  const prob = (probVal * 100).toFixed(1);
                                  return (
                                    <div
                                      key={t}
                                      style={{
                                        backgroundColor: 'var(--bg-inset)',
                                        border: `1px solid ${ai.predicted_tier === t ? TIER_METER_COLORS[t] : 'var(--border-default)'}`,
                                        borderRadius: '3px',
                                        padding: '0.25rem 0.15rem'
                                      }}
                                    >
                                      <div style={{ fontSize: '0.62rem', color: TIER_METER_COLORS[t], fontWeight: 600 }}>{t}</div>
                                      <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-primary)', fontFamily: 'JetBrains Mono, monospace' }}>{prob}%</div>
                                    </div>
                                  );
                                })}
                              </div>
                              <div style={{ marginTop: '0.45rem', fontSize: '0.66rem', color: 'var(--text-muted)' }}>
                                Softmax distribution across discrete risk tiers (uncalibrated)
                              </div>
                            </div>

                            {/* Box 4: Asset Context Evidence */}
                            <div className="evidence-box">
                              <div className="evidence-box-title">
                                <SlidersIcon size={12} />
                                <span>Asset Context Evidence</span>
                              </div>
                              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '0.3rem', fontSize: '0.72rem' }}>
                                <div><span style={{ color: 'var(--text-muted)' }}>Environment:</span> <strong style={{ color: 'var(--text-primary)' }}>{ctx.environment || 'unknown'}</strong></div>
                                <div><span style={{ color: 'var(--text-muted)' }}>Classification:</span> <strong style={{ color: 'var(--text-primary)' }}>{ctx.data_classification || 'unknown'}</strong></div>
                                <div><span style={{ color: 'var(--text-muted)' }}>Criticality:</span> <strong style={{ color: 'var(--text-primary)' }}>{ctx.business_criticality || 'unknown'}</strong></div>
                                <div><span style={{ color: 'var(--text-muted)' }}>Internet Facing:</span> <strong style={{ color: ctx.internet_facing === true ? 'var(--tier-critical)' : 'var(--text-primary)' }}>{String(ctx.internet_facing ?? 'unknown')}</strong></div>
                                <div><span style={{ color: 'var(--text-muted)' }}>Compliance:</span> <strong style={{ color: ctx.compliance_scope ? 'var(--text-link)' : 'var(--text-primary)' }}>{ctx.compliance_scope ? 'In Scope' : 'Out of Scope'}</strong></div>
                                <div><span style={{ color: 'var(--text-muted)' }}>Context Match:</span> <strong style={{ color: ctx.is_context_provided ? '#4ade80' : 'var(--text-muted)' }}>{ctx.is_context_provided ? 'Explicit' : 'Default Fallback'}</strong></div>
                              </div>
                              <div style={{ marginTop: '0.4rem', fontSize: '0.66rem', color: 'var(--text-muted)' }}>
                                Source: {ctx.context_source || 'simulated_deployment_metadata'}
                              </div>
                            </div>

                            {/* Box 5: Code Block Evidence */}
                            {real.code_block && real.code_block.length > 0 ? (
                              <div className="evidence-box" style={{ gridColumn: '1 / -1' }}>
                                <div className="evidence-box-title">
                                  <CodeIcon size={12} />
                                  <span>Offending Terraform HCL ({real.file_path}{real.line_range?.length === 2 ? ` : L${real.line_range[0]}-L${real.line_range[1]}` : ''})</span>
                                </div>
                                <div style={{
                                  backgroundColor: 'var(--bg-inset)',
                                  border: '1px solid var(--border-default)',
                                  borderRadius: '4px',
                                  padding: '0.5rem 0.75rem',
                                  overflowX: 'auto',
                                  maxHeight: '200px',
                                  lineHeight: '1.45',
                                }}>
                                  {real.code_block.map((lineEntry, idx) => {
                                    let lineNum = idx + 1;
                                    let lineCode = '';
                                    if (Array.isArray(lineEntry)) {
                                      lineNum = lineEntry[0];
                                      lineCode = lineEntry[1];
                                    } else if (typeof lineEntry === 'object' && lineEntry !== null) {
                                      lineNum = lineEntry.line ?? (idx + 1);
                                      lineCode = lineEntry.code ?? JSON.stringify(lineEntry);
                                    } else {
                                      lineCode = String(lineEntry);
                                    }
                                    return (
                                      <div key={idx} style={{ display: 'flex', gap: '0.85rem' }}>
                                        <span style={{ color: 'var(--text-muted)', userSelect: 'none', minWidth: '2.2rem', textAlign: 'right', fontFamily: 'monospace', fontSize: '11px' }}>
                                          {lineNum}
                                        </span>
                                        <span style={{ color: 'var(--text-primary)', whiteSpace: 'pre-wrap', fontFamily: 'monospace', fontSize: '12px' }}>
                                          {lineCode.replace(/[\r\n]+$/, '')}
                                        </span>
                                      </div>
                                    );
                                  })}
                                </div>
                              </div>
                            ) : (
                              <div className="evidence-box">
                                <div className="evidence-box-title">
                                  <CodeIcon size={12} />
                                  <span>Source Reference</span>
                                </div>
                                <div style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>
                                  File: <code style={{ color: 'var(--text-link)' }}>{real.file_path || 'Unknown'}</code>
                                  {real.line_range?.length === 2 && (
                                    <span> (Lines {real.line_range[0]} - {real.line_range[1]})</span>
                                  )}
                                </div>
                              </div>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
