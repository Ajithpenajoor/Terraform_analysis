import React, { useState } from 'react';
import {
  PlayIcon,
  SlidersIcon,
  CheckCircleIcon,
  DatabaseIcon,
  GlobeIcon,
  LockIcon,
  KeyIcon,
  ServerIcon,
  FileTextIcon,
  TerminalIcon,
  RefreshCwIcon,
} from './icons';

// Testbed Suites (Full Directory Scans)
const TESTBED_SUITES = [
  {
    id: 'insecure',
    label: 'Insecure Configuration Testbed',
    value: 'insecure',
    type: 'sample',
    desc: 'Comprehensive vulnerable benchmark with public storage, unrestricted ingress, and plaintext configurations.',
    badge: 'Vulnerable Benchmark',
    status: 'insecure',
    detail: 'Full Directory · 8 Resource Types · High Exposure',
  },
  {
    id: 'secure',
    label: 'Hardened Configuration Testbed',
    value: 'secure',
    type: 'sample',
    desc: 'Compliant reference architecture implementing strict least-privilege IAM, KMS encryption, and isolated VPC.',
    badge: 'CIS Compliant',
    status: 'hardened',
    detail: 'Full Directory · 8 Resource Types · Zero Violations',
  },
];

// Baseline Comparison (Comparative Extremes)
const BASELINE_COMPARISONS = [
  {
    id: 'baseline-hardened',
    label: 'Hardened Baseline',
    value: 'terraform_samples/secure/sample_most_secure.tf',
    type: 'path',
    tag: '0 Findings',
    pathSnippet: 'secure/sample_most_secure.tf',
    status: 'hardened',
    desc: 'Compliant reference architecture meeting static policy standards without violations.',
  },
  {
    id: 'baseline-critical',
    label: 'Critical Exposure',
    value: 'terraform_samples/insecure/sample_least_secure.tf',
    type: 'path',
    tag: 'Worst-Case',
    pathSnippet: 'insecure/sample_least_secure.tf',
    status: 'critical',
    desc: 'Compound failure test case with unrestricted ingress and unencrypted storage.',
  },
];

// Security Test Scenarios (Domain Scenarios)
const SECURITY_SCENARIOS = [
  {
    label: 'S3 Public Access',
    value: 'terraform_samples/insecure/s3_public_access.tf',
    type: 'path',
    domain: 'Storage',
    status: 'exposed',
    pathSnippet: 's3_public_access.tf',
  },
  {
    label: 'Security Groups',
    value: 'terraform_samples/insecure/security_groups.tf',
    type: 'path',
    domain: 'Network',
    status: 'exposed',
    pathSnippet: 'security_groups.tf',
  },
  {
    label: 'Storage Encryption',
    value: 'terraform_samples/insecure/storage_encryption.tf',
    type: 'path',
    domain: 'KMS / EBS',
    status: 'exposed',
    pathSnippet: 'storage_encryption.tf',
  },
  {
    label: 'IAM Policies',
    value: 'terraform_samples/insecure/iam_policies.tf',
    type: 'path',
    domain: 'Identity',
    status: 'exposed',
    pathSnippet: 'iam_policies.tf',
  },
  {
    label: 'VPC & Compute (Exposed)',
    value: 'terraform_samples/insecure/sample_compute_vpc_insecure.tf',
    type: 'path',
    domain: 'Compute',
    status: 'exposed',
    pathSnippet: 'sample_compute_vpc_insecure.tf',
  },
  {
    label: 'VPC & Compute (Hardened)',
    value: 'terraform_samples/secure/sample_compute_vpc_secure.tf',
    type: 'path',
    domain: 'Compute',
    status: 'hardened',
    pathSnippet: 'sample_compute_vpc_secure.tf',
  },
  {
    label: 'Audit & Messaging (Exposed)',
    value: 'terraform_samples/insecure/sample_audit_messaging_insecure.tf',
    type: 'path',
    domain: 'Audit / SNS',
    status: 'exposed',
    pathSnippet: 'sample_audit_messaging_insecure.tf',
  },
  {
    label: 'Audit & Messaging (Hardened)',
    value: 'terraform_samples/secure/sample_audit_messaging_secure.tf',
    type: 'path',
    domain: 'Audit / SNS',
    status: 'hardened',
    pathSnippet: 'sample_audit_messaging_secure.tf',
  },
];

function getDomainIcon(domain) {
  switch (domain) {
    case 'Storage':
      return <DatabaseIcon size={12} />;
    case 'Network':
      return <GlobeIcon size={12} />;
    case 'KMS / EBS':
      return <LockIcon size={12} />;
    case 'Identity':
      return <KeyIcon size={12} />;
    case 'Compute':
      return <ServerIcon size={12} />;
    case 'Audit / SNS':
      return <FileTextIcon size={12} />;
    default:
      return <FileTextIcon size={12} />;
  }
}

export default function ScanLauncher({ onScan, isScanning }) {
  const [targetPath, setTargetPath] = useState('insecure');
  const [isSampleName, setIsSampleName] = useState(true);
  const [showOverrides, setShowOverrides] = useState(false);

  // Optional Context Override inputs
  const [environment, setEnvironment] = useState('');
  const [dataClassification, setDataClassification] = useState('');
  const [businessCriticality, setBusinessCriticality] = useState('');
  const [internetFacing, setInternetFacing] = useState('');
  const [complianceScope, setComplianceScope] = useState('');

  const activeOverrideCount = [
    environment,
    dataClassification,
    businessCriticality,
    internetFacing,
    complianceScope,
  ].filter((v) => v !== '').length;

  const handleClearOverrides = () => {
    setEnvironment('');
    setDataClassification('');
    setBusinessCriticality('');
    setInternetFacing('');
    setComplianceScope('');
  };

  const handleSelectPreset = (preset) => {
    setTargetPath(preset.value);
    setIsSampleName(preset.type === 'sample');
  };

  const handleSubmit = (e) => {
    e.preventDefault();

    const payload = {};
    if (isSampleName) {
      payload.sample_name = targetPath;
    } else {
      payload.target_path = targetPath;
    }

    // Build context overrides if provided
    const contextOverride = {};
    if (environment) contextOverride.environment = environment;
    if (dataClassification) contextOverride.data_classification = dataClassification;
    if (businessCriticality) contextOverride.business_criticality = businessCriticality;
    if (internetFacing !== '') contextOverride.internet_facing = internetFacing === 'true';
    if (complianceScope !== '') contextOverride.compliance_scope = complianceScope === 'true';

    if (Object.keys(contextOverride).length > 0) {
      payload.context_override = contextOverride;
    }

    onScan(payload);
  };

  return (
    <div className="launcher-surface">
      {/* 1. Header Bar with Functional Title & Overrides Toggle */}
      <div className="launcher-header">
        <div className="launcher-header-left">
          <div className="launcher-title-row">
            <h2 className="launcher-heading">Target Configuration & Scan Execution</h2>
            <span className="launcher-engine-tag">Checkov v3 + XGBoost</span>
          </div>
          <p className="launcher-desc">
            Select an infrastructure testbed suite, baseline comparison, or targeted security scenario to execute automated static code analysis and machine learning risk prioritization.
          </p>
        </div>

        <div className="launcher-header-right">
          <button
            type="button"
            className={`btn-override-toggle ${showOverrides || activeOverrideCount > 0 ? 'active' : ''}`}
            onClick={() => setShowOverrides(!showOverrides)}
            title="Configure simulated runtime posture context"
          >
            <SlidersIcon size={13} />
            <span>Context Overrides</span>
            {activeOverrideCount > 0 && (
              <span className="override-count-pill">{activeOverrideCount}</span>
            )}
          </button>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="launcher-form">
        <div className="launcher-body">
          {/* Section A: Testbed Suites */}
          <div className="sec-subgroup">
            <div className="sec-subgroup-header">
              <div className="sec-subgroup-title">
                <span>Testbed Suites</span>
              </div>
              <span className="sec-subgroup-hint">Full directory evaluation benchmarks</span>
            </div>

            <div className="testbed-grid">
              {TESTBED_SUITES.map((p) => {
                const isActive = targetPath === p.value;
                const isHardened = p.status === 'hardened';
                return (
                  <button
                    key={p.value}
                    type="button"
                    className={`testbed-card ${isActive ? 'selected' : ''} ${isHardened ? 'hardened' : 'insecure'}`}
                    onClick={() => handleSelectPreset(p)}
                    disabled={isScanning}
                  >
                    <div className="testbed-card-header">
                      <div className="testbed-card-title-group">
                        <span className={`posture-dot ${isHardened ? 'green' : 'red'}`} />
                        <span className="testbed-card-title">{p.label}</span>
                      </div>
                      <span className={`posture-badge ${isHardened ? 'hardened' : 'insecure'}`}>
                        {p.badge}
                      </span>
                    </div>

                    <p className="testbed-card-desc">{p.desc}</p>

                    <div className="testbed-card-footer">
                      <span className="testbed-detail-text">{p.detail}</span>
                      {isActive && (
                        <span className="selection-indicator">
                          <CheckCircleIcon size={13} />
                          <span>Selected</span>
                        </span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Section B: Baseline Comparison */}
          <div className="sec-subgroup">
            <div className="sec-subgroup-header">
              <div className="sec-subgroup-title">
                <span>Baseline Comparison</span>
              </div>
              <span className="sec-subgroup-hint">Polar contrast between compliant and worst-case posture</span>
            </div>

            <div className="baseline-grid">
              {BASELINE_COMPARISONS.map((p) => {
                const isActive = targetPath === p.value;
                const isHardened = p.status === 'hardened';
                return (
                  <button
                    key={p.value}
                    type="button"
                    className={`baseline-card ${isActive ? 'selected' : ''} ${isHardened ? 'hardened' : 'critical'}`}
                    onClick={() => handleSelectPreset(p)}
                    disabled={isScanning}
                  >
                    <div className="baseline-card-top">
                      <div className="baseline-title-group">
                        <span className={`posture-badge ${isHardened ? 'hardened' : 'critical'}`}>
                          {p.tag}
                        </span>
                        <span className="baseline-card-title">{p.label}</span>
                      </div>
                      {isActive && (
                        <span className="selection-indicator">
                          <CheckCircleIcon size={12} />
                          <span>Active</span>
                        </span>
                      )}
                    </div>

                    <p className="baseline-card-desc">{p.desc}</p>

                    <div className="baseline-card-path">
                      <code>{p.pathSnippet}</code>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Section C: Security Test Scenarios */}
          <div className="sec-subgroup">
            <div className="sec-subgroup-header">
              <div className="sec-subgroup-title">
                <span>Security Test Scenarios</span>
              </div>
              <span className="sec-subgroup-hint">Targeted AWS resource templates by security control vector</span>
            </div>

            <div className="scenarios-grid">
              {SECURITY_SCENARIOS.map((p) => {
                const isActive = targetPath === p.value;
                const isHardened = p.status === 'hardened';
                return (
                  <button
                    key={p.value}
                    type="button"
                    className={`scenario-card ${isActive ? 'selected' : ''}`}
                    onClick={() => handleSelectPreset(p)}
                    disabled={isScanning}
                  >
                    <div className="scenario-card-top">
                      <span className="domain-pill">
                        {getDomainIcon(p.domain)}
                        <span>{p.domain}</span>
                      </span>
                      <span
                        className={`scenario-posture-dot ${isHardened ? 'hardened' : 'exposed'}`}
                        title={isHardened ? 'Hardened Configuration' : 'Exposed Configuration'}
                      />
                    </div>

                    <div className="scenario-card-body">
                      <div className="scenario-name" title={p.label}>{p.label}</div>
                      <code className="scenario-file">{p.pathSnippet}</code>
                    </div>

                    {isActive && (
                      <div className="scenario-active-bar" />
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Optional Context Overrides Drawer */}
        {showOverrides && (
          <div className="overrides-drawer">
            <div className="overrides-drawer-header">
              <div className="overrides-title-group">
                <SlidersIcon size={14} className="text-secondary" />
                <span className="overrides-drawer-title">Simulated Runtime Posture & Environmental Context</span>
              </div>
              {activeOverrideCount > 0 && (
                <button
                  type="button"
                  className="btn-clear-overrides"
                  onClick={handleClearOverrides}
                >
                  Clear Overrides ({activeOverrideCount})
                </button>
              )}
            </div>

            <p className="overrides-drawer-desc">
              Inject simulated deployment environment attributes into the XGBoost feature pipeline to evaluate how deployment tier, internet exposure, and business criticality alter risk prioritization.
            </p>

            <div className="overrides-grid">
              <div className="override-field">
                <label className="override-label">Environment Tier</label>
                <select
                  className="override-select"
                  value={environment}
                  onChange={(e) => setEnvironment(e.target.value)}
                  disabled={isScanning}
                >
                  <option value="">Inherit Target Default</option>
                  <option value="production">Production (Tier 3)</option>
                  <option value="staging">Staging (Tier 2)</option>
                  <option value="development">Development (Tier 1)</option>
                  <option value="sandbox">Sandbox (Tier 0)</option>
                </select>
              </div>

              <div className="override-field">
                <label className="override-label">Data Classification</label>
                <select
                  className="override-select"
                  value={dataClassification}
                  onChange={(e) => setDataClassification(e.target.value)}
                  disabled={isScanning}
                >
                  <option value="">Inherit Target Default</option>
                  <option value="restricted">Restricted (Class 3)</option>
                  <option value="confidential">Confidential (Class 2)</option>
                  <option value="internal">Internal (Class 1)</option>
                  <option value="public">Public (Class 0)</option>
                </select>
              </div>

              <div className="override-field">
                <label className="override-label">Business Criticality</label>
                <select
                  className="override-select"
                  value={businessCriticality}
                  onChange={(e) => setBusinessCriticality(e.target.value)}
                  disabled={isScanning}
                >
                  <option value="">Inherit Target Default</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>

              <div className="override-field">
                <label className="override-label">Internet Exposure</label>
                <select
                  className="override-select"
                  value={internetFacing}
                  onChange={(e) => setInternetFacing(e.target.value)}
                  disabled={isScanning}
                >
                  <option value="">Inherit Target Default</option>
                  <option value="true">True (Exposed to 0.0.0.0/0)</option>
                  <option value="false">False (Internal VPC only)</option>
                </select>
              </div>

              <div className="override-field">
                <label className="override-label">Compliance Scope</label>
                <select
                  className="override-select"
                  value={complianceScope}
                  onChange={(e) => setComplianceScope(e.target.value)}
                  disabled={isScanning}
                >
                  <option value="">Inherit Target Default</option>
                  <option value="true">In Scope (HIPAA / PCI / SOC2)</option>
                  <option value="false">Out of Scope</option>
                </select>
              </div>
            </div>
          </div>
        )}

        {/* Action Controls Bar (Target Path & Primary Scan Execution) */}
        <div className="action-toolbar">
          <div className="target-input-shell">
            <span className="target-label">
              <TerminalIcon size={13} />
              <span>TARGET</span>
            </span>
            <input
              type="text"
              className="target-text-field"
              value={targetPath}
              onChange={(e) => {
                setTargetPath(e.target.value);
                setIsSampleName(e.target.value === 'secure' || e.target.value === 'insecure');
              }}
              placeholder="e.g. terraform_samples/insecure/s3_public_access.tf"
              disabled={isScanning}
              required
            />
            {isSampleName && (
              <span className="target-mode-pill">Directory Suite</span>
            )}
          </div>

          <button
            type="submit"
            className="btn-scan-primary"
            disabled={isScanning}
          >
            {isScanning ? (
              <>
                <RefreshCwIcon size={13} className="spin-icon" />
                <span>Scanning & Triaging...</span>
              </>
            ) : (
              <>
                <PlayIcon size={12} />
                <span>Run Scan & Triage</span>
              </>
            )}
          </button>
        </div>
      </form>
    </div>
  );
}
