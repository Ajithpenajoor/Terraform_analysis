/**
 * API Service Client for AI IaC Risk Prioritization Backend.
 * 
 * Interacts with FastAPI backend endpoints at /api/v1.
 * Local execution only - no external cloud calls.
 */

const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000/api/v1';

async function request(endpoint, options = {}) {
  const url = `${API_BASE}${endpoint}`;
  const config = {
    headers: {
      'Content-Type': 'application/json',
      ...options.headers,
    },
    ...options,
  };

  try {
    const response = await fetch(url, config);
    if (!response.ok) {
      let errorDetail = `HTTP Error ${response.status}: ${response.statusText}`;
      try {
        const errorJson = await response.json();
        if (errorJson.detail) {
          errorDetail = typeof errorJson.detail === 'string' 
            ? errorJson.detail 
            : JSON.stringify(errorJson.detail);
        }
      } catch {
        // Fallback to response text if not JSON
      }
      throw new Error(errorDetail);
    }
    return await response.json();
  } catch (err) {
    console.error(`API Request Failed [${endpoint}]:`, err);
    throw err;
  }
}

export const api = {
  // Health & Service Status
  async getHealth() {
    return request('/health');
  },

  // Model Metadata & Research Evaluation Benchmarks
  async getModelMetrics() {
    return request('/models/metrics');
  },

  async getModelInfo() {
    return request('/model/info');
  },

  async getEvaluation() {
    return request('/evaluation');
  },

  // Hybrid Research Controlled Experiments & Dataset Analytics
  async getResearchExperiments() {
    return request('/research/experiments');
  },

  // Trigger Static Scan & AI Prioritization
  async triggerScan(payload) {
    return request('/scan', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  // Scan History
  async getScans(limit = 20) {
    return request(`/scans?limit=${limit}`);
  },

  // Single Scan Result & Prioritized Findings
  async getScanDetails(scanId) {
    return request(`/scans/${scanId}`);
  },

  // Direct Findings Endpoint
  async getFindings(scanId) {
    return request(`/findings/${scanId}`);
  },

  // What-If Simulation
  async simulateContext(payload) {
    return request('/simulate', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
};

export default api;
