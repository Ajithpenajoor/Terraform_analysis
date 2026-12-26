import React, { useState, useEffect } from 'react';
import api from '../services/api';
import { SlidersIcon, AlertTriangleIcon } from './icons';

export default function SimulationModal({ item, onClose }) {
  if (!item) return null;

  const real = item.real_checkov_finding || {};
  const initialCtx = item.simulated_context || {};

  // Editable simulation context state
  const [environment, setEnvironment] = useState(initialCtx.environment || 'development');
  const [dataClassification, setDataClassification] = useState(initialCtx.data_classification || 'internal');
  const [businessCriticality, setBusinessCriticality] = useState(initialCtx.business_criticality || 'medium');
  const [internetFacing, setInternetFacing] = useState(initialCtx.internet_facing ?? false);
  const [complianceScope, setComplianceScope] = useState(initialCtx.compliance_scope ?? false);

  // Simulation result state
  const [simulationResult, setSimulationResult] = useState(null);
  const [isSimulating, setIsSimulating] = useState(false);
  const [simError, setSimError] = useState(null);

  const runSimulation = async () => {
    setIsSimulating(true);
    setSimError(null);
    try {
      const payload = {
        finding_data: {
          check_id: real.check_id,
          title: real.title,
          resource_id: real.resource_id,
          file_path: real.file_path,
          base_severity: real.base_severity || 'MEDIUM',
        },
        context_override: {
          environment,
          data_classification: dataClassification,
          business_criticality: businessCriticality,
          internet_facing: internetFacing,
          compliance_scope: complianceScope,
        },
      };

      const result = await api.simulateContext(payload);
      setSimulationResult(result);
    } catch (err) {
      setSimError(err.message || 'Simulation request failed');
    } finally {
      setIsSimulating(false);
    }
  };

  useEffect(() => {
    runSimulation();
  }, [environment, dataClassification, businessCriticality, internetFacing, complianceScope]);

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal-content" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <SlidersIcon size={16} className="text-secondary" />
            <div>
              <h3 style={{ fontSize: '0.95rem', fontWeight: 600 }}>What-If Context Simulation</h3>
              <div style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>
                Test how hypothetical environmental and asset shifts alter ML risk prioritization
              </div>
            </div>
          </div>
          <button type="button" className="modal-close" onClick={onClose}>
            &times;
          </button>
        </div>

        <div className="modal-body">
          {/* Finding Reference Header */}
          <div style={{
            backgroundColor: 'var(--bg-primary)',
            border: '1px solid var(--border-default)',
            borderRadius: '6px',
            padding: '0.75rem 1rem',
            marginBottom: '1rem',
          }}>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', marginBottom: '0.25rem' }}>
              <span className={`tier-badge tier-${real.base_severity || 'UNKNOWN'}`} style={{ fontSize: '10px' }}>
                SAST: {real.base_severity}
              </span>
              <strong style={{ color: 'var(--text-primary)' }}>{real.check_id}</strong>
              <span style={{ color: 'var(--text-muted)' }}>•</span>
              <span style={{ color: 'var(--text-secondary)', fontSize: '0.78rem' }}>{real.title}</span>
            </div>
            <code style={{ fontSize: '11px', color: 'var(--text-link)' }}>{real.resource_id}</code>
          </div>

          {/* Context Override Controls */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '0.75rem', marginBottom: '1.25rem' }}>
            <div>
              <label className="form-label">Simulated Environment</label>
              <select
                className="form-select"
                value={environment}
                onChange={(e) => setEnvironment(e.target.value)}
              >
                <option value="production">Production (Tier 3)</option>
                <option value="staging">Staging (Tier 2)</option>
                <option value="development">Development (Tier 1)</option>
                <option value="sandbox">Sandbox (Tier 0)</option>
              </select>
            </div>

            <div>
              <label className="form-label">Data Classification</label>
              <select
                className="form-select"
                value={dataClassification}
                onChange={(e) => setDataClassification(e.target.value)}
              >
                <option value="restricted">Restricted (Class 3)</option>
                <option value="confidential">Confidential (Class 2)</option>
                <option value="internal">Internal (Class 1)</option>
                <option value="public">Public (Class 0)</option>
              </select>
            </div>

            <div>
              <label className="form-label">Business Criticality</label>
              <select
                className="form-select"
                value={businessCriticality}
                onChange={(e) => setBusinessCriticality(e.target.value)}
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>

            <div>
              <label className="form-label">Internet Exposure</label>
              <select
                className="form-select"
                value={internetFacing ? 'true' : 'false'}
                onChange={(e) => setInternetFacing(e.target.value === 'true')}
              >
                <option value="true">True (Exposed to 0.0.0.0/0)</option>
                <option value="false">False (Internal VPC only)</option>
              </select>
            </div>

            <div>
              <label className="form-label">Compliance Scope</label>
              <select
                className="form-select"
                value={complianceScope ? 'true' : 'false'}
                onChange={(e) => setComplianceScope(e.target.value === 'true')}
              >
                <option value="true">In Scope (HIPAA/PCI/SOC2)</option>
                <option value="false">Out of Scope</option>
              </select>
            </div>
          </div>

          {/* Simulation Output Card */}
          {simError && (
            <div style={{ color: 'var(--tier-critical)', fontSize: '0.8rem', padding: '0.5rem', marginBottom: '0.5rem' }}>
              Simulation failed: {simError}
            </div>
          )}

          {simulationResult && (
            <div style={{
              backgroundColor: 'var(--bg-primary)',
              border: '1px solid var(--border-default)',
              borderRadius: '6px',
              padding: '1rem',
            }}>
              <div style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                paddingBottom: '0.75rem',
                borderBottom: '1px solid var(--border-default)',
                marginBottom: '0.75rem',
                flexWrap: 'wrap',
                gap: '0.5rem',
              }}>
                <div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Original Baseline
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', marginTop: '0.2rem' }}>
                    <span className={`tier-badge tier-${simulationResult.original_tier}`}>
                      {simulationResult.original_tier}
                    </span>
                    <span style={{ fontWeight: 600, color: 'var(--text-secondary)' }}>
                      Score: {simulationResult.original_score?.toFixed(1)}
                    </span>
                  </div>
                </div>

                <div style={{ textAlign: 'center', color: 'var(--text-muted)', fontSize: '1.1rem' }}>
                  →
                </div>

                <div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Simulated Outcome
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', marginTop: '0.2rem' }}>
                    <span className={`tier-badge tier-${simulationResult.simulated_tier}`}>
                      {simulationResult.simulated_tier}
                    </span>
                    <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                      Score: {simulationResult.simulated_score?.toFixed(1)}
                    </span>
                  </div>
                </div>

                <div style={{
                  padding: '0.3rem 0.65rem',
                  borderRadius: '4px',
                  backgroundColor: simulationResult.score_delta > 0
                    ? 'var(--tier-critical-bg)'
                    : simulationResult.score_delta < 0
                      ? 'var(--shift-demoted-bg)'
                      : 'var(--bg-secondary)',
                  color: simulationResult.score_delta > 0
                    ? 'var(--tier-critical)'
                    : simulationResult.score_delta < 0
                      ? 'var(--shift-demoted)'
                      : 'var(--text-secondary)',
                  fontWeight: 600,
                  fontSize: '0.8rem',
                }}>
                  {simulationResult.score_delta > 0
                    ? `+${simulationResult.score_delta.toFixed(1)} points`
                    : `${simulationResult.score_delta.toFixed(1)} points`}
                </div>
              </div>

              <p style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', lineHeight: '1.45', margin: 0 }}>
                {simulationResult.explanation}
              </p>
            </div>
          )}
        </div>

        <div className="modal-footer">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
