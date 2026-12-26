import React from 'react';
import { ShieldIcon } from './icons';

export default function Header({ health, modelInfo }) {
  const isHealthy = Boolean(health && (health.status === 'healthy' || health.status === 'ok'));

  const modelVersion = modelInfo?.model_version
    ? `XGBoost v${modelInfo.model_version}`
    : 'XGBoost v1.0.0';

  return (
    <header className="header">
      <div className="header-brand">
        <div className="brand-icon-wrapper" aria-hidden="true">
          <ShieldIcon size={16} />
        </div>
        <div>
          <div className="brand-title">
            <span>IaC Security Triage Engine</span>
          </div>
          <div className="brand-subtitle">
            Context-Enriched Risk Prioritization of Checkov Static Findings
          </div>
        </div>
      </div>

      <div className="header-status-group">
        <div className="status-badge" title="FastAPI Backend Health">
          <span className={`status-dot ${isHealthy ? 'online' : 'offline'}`} />
          <span>API: <strong>{isHealthy ? 'Connected' : 'Offline'}</strong></span>
        </div>

        <div className="status-badge" title="Active Machine Learning Inference Model">
          <span>Model: <strong>{modelVersion}</strong></span>
        </div>

        <div className="status-badge" title="Static Infrastructure Security Scanner">
          <span>Engine: <strong>Checkov v3</strong></span>
        </div>
      </div>
    </header>
  );
}
