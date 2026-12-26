# Frontend Application (React + Vite)

This directory will host the React + Vite frontend dashboard for the "AI-Based Risk Prioritization of Terraform Security Misconfigurations Using Checkov" research project.

### Planned Technology Stack:
- **Framework**: React 18+ / 19
- **Build Tool**: Vite
- **Styling**: Tailwind CSS
- **Visualization**: Chart.js & react-chartjs-2
- **Icons**: Lucide React
- **API Client**: Axios

### Key Dashboard Components (to be created in Phase 7):
1. **Summary Overview**: Metric cards showing total findings, critical risks, context-elevated risks, and average risk score.
2. **Scan Launcher**: Interface to trigger a Checkov scan on secure or insecure Terraform samples, with customizable context parameters (Environment, Internet Facing, Data Classification, etc.).
3. **Prioritized Findings Queue**: Interactive table comparing Checkov Base Severity vs. AI Dynamic Risk Score with sorting, filtering, and remediation guidance.
4. **Analytics & Explainability Charts**: Visualizing risk distribution, feature attribution weights (e.g., how much public exposure or data classification contributed to score), and resource breakdown.
