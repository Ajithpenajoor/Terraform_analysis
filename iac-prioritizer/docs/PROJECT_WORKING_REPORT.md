# AI-Based Risk Prioritization of Terraform Security Misconfigurations Using Checkov

## What This Project Does and Why It Is Needed

Cloud teams today define servers, storage, databases, networks, and access permissions in **Terraform** blueprint files—an approach known as Infrastructure as Code (IaC). Before launching any real cloud infrastructure, teams run static security scanners such as **Checkov** on these files to catch configuration mistakes like public storage buckets, unencrypted disks, open firewall ports, or overly broad user permissions.

Although Checkov reliably detects rule violations, it creates a major operational problem called **alert fatigue**:

- **No awareness of deployment context:** A static scanner evaluates every resource in isolation. An unencrypted storage bucket in a harmless developer sandbox raises the same alarm as an identical bucket in a live production environment holding confidential customer data.
- **Missing severity ratings:** Across open-source Checkov rules, most findings do not even specify a severity level and appear simply as `UNSPECIFIED`.
- **Unranked alert backlogs:** Scanning a realistic infrastructure repository produces dozens or hundreds of warnings at once, leaving engineers unsure which problems actually need immediate fixing.

The **IaC Security Triage Engine** solves this by acting as an intelligent prioritization layer on top of Checkov. It combines **what Checkov found in the Terraform files** with **where and how each resource is used** (environmental context), then uses a trained **XGBoost machine learning model** to score, classify, and rank every finding from highest urgency to lowest.

---

## Main Building Blocks of the System

The application operates through three connected layers:

1. **Web Control Center (React + Vite):** A dark-themed cybersecurity dashboard where users choose targets to scan, optionally simulate deployment environments, examine ranked findings, run live "What-If" experiments, inspect scan history, and view model evaluation charts.
2. **Backend Processing & AI Engine (FastAPI + Python + Checkov + XGBoost):** Receives scan requests, runs Checkov safely on local Terraform files, combines technical clues with organizational context, executes XGBoost risk predictions, and attaches plain-language explanations.
3. **Audit Database (SQLite):** Permanently stores every completed scan run, target path, scan duration, and prioritized finding list so teams can reload past assessments anytime.

---

## How the Live Application Works (Step by Step)

Every time a user launches a scan from the dashboard, the system executes a five-stage pipeline:

```
[ 1. Select Terraform Target & Optional Environment Overrides ]
                              |
                              v
[ 2. Run Checkov Scanner Locally (Read-Only, Zero Cloud Risk) ]
                              |
                              v
[ 3. Enrich Alerts with Code Clues + Business Context (16 Signals) ]
                              |
                              v
[ 4. XGBoost Scores & Ranks Findings (LOW / MEDIUM / HIGH / CRITICAL) ]
                              |
                              v
[ 5. Save to SQLite History & Explore Dashboard / "What-If" Simulator ]
```

### Stage 1: Selecting a Target and Setting Optional Context
In the **Target Configuration & Scan Execution** panel, the user selects what Terraform files to evaluate:
- **Testbed Suites:** Full-directory scans comparing an *Insecure Configuration Testbed* against a *Hardened Configuration Testbed*.
- **Baseline Comparison:** Side-by-side extremes contrasting a *Hardened Baseline* (zero violations) with a *Critical Exposure* worst-case setup.
- **Security Test Scenarios:** Eight focused AWS scenarios covering S3 Public Access, Security Groups, Storage Encryption, IAM Policies, VPC & Compute (Exposed and Hardened), and Audit & Messaging (Exposed and Hardened).
- **Custom Path & Context Overrides:** Users can type any local Terraform file or folder path and optionally open **Context Overrides** to simulate deployment posture—Environment Tier (Production, Staging, Development, Sandbox), Data Classification (Restricted to Public), Business Criticality, Internet Exposure, and Regulatory Compliance Scope (HIPAA, PCI, SOC 2).

### Stage 2: Safe Static Scanning with Checkov
Clicking **Run Scan & Triage** sends the selection to the backend. The backend verifies that the local path is safe and valid, then runs **Checkov** in read-only static mode—meaning no cloud credentials, internet access, or real cloud deployment ever occur. Checkov checks every Terraform resource against its policy rules and returns passed checks, failed checks, affected resource names, file paths, line numbers, and default scanner severities.

### Stage 3: Context Enrichment (Connecting Code Flaws to Business Impact)
Static alerts alone only describe blueprint mistakes. To capture real operational urgency, the enrichment engine turns each failed Checkov finding into **16 structured risk signals**:

- **9 Technical Scanner Signals:** Resource family (S3, IAM, Security Group, RDS database, EBS disk, or Other), issue category (public access, encryption, IAM privilege, network exposure, or general hygiene), numerical base severity, a flag showing if Checkov omitted severity, evidence flags (open internet access, missing encryption, or wildcard `*` permissions), total failures on that resource, and block size.
- **7 Environmental Context Signals:** Environment tier, data sensitivity, business criticality, production flag, sensitive-data flag, compliance scope flag, and a flag showing whether deployment context was provided.

If no manual overrides are given, the system looks up the resource in its local context store. For public code lacking runtime tags, it marks context honestly as *unknown* instead of guessing.

### Stage 4: AI Scoring, Queue Ranking, and Contextual Explanations
The **XGBoost** model evaluates all 16 signals simultaneously—learning interactions that simple rules miss, such as how an encryption gap on an internal sandbox disk differs from one on an internet-facing production database. It predicts probabilities across four priority tiers: **LOW**, **MEDIUM**, **HIGH**, and **CRITICAL**.

To sort findings smoothly from top to bottom, the engine converts those four probabilities into a single **Priority Ranking Score (0 to 100)** using weighted tier expectations (15 for Low, 45 for Medium, 72 for High, and 95 for Critical). *(This score is a relative urgency index for ordering remediation work—not a percentage probability of a breach.)*

The system also compares the AI tier against Checkov's raw severity to report **Contextual Dynamics**:
- **Elevated:** Priority rises because the resource runs in production, stores sensitive data, or faces the public internet.
- **Demoted (Dampened):** Priority drops because the resource sits in an isolated sandbox or development environment with non-sensitive data.
- **Concordant:** AI urgency matches the static rating.

Plain-English **Supporting Factors** accompany every finding so engineers see exactly why its priority shifted.

### Stage 5: Dashboard Inspection, History, and Live "What-If" Simulation
Results update the dashboard immediately:
- **Summary Strip:** Shows total Checkov findings, Critical & High counts, Elevated vs. Dampened shifts, and Mean Priority Index.
- **Prioritized Findings Table:** Displays violations sorted highest-score-first. Users can search by Check ID, resource, or file path, filter by AI tier or shift direction, and expand any row to inspect Terraform code lines, remediation links, probability bars, and risk drivers.
- **What-If Context Simulation:** Clicking **Simulate Context** opens an interactive window where changing environment or sensitivity dropdowns (e.g., moving a disk from Development/Internal to Production/Restricted) triggers real-time backend recalculation of the AI tier, ranking score, and score change.
- **Scan History Tab:** Reads SQLite records so teams can reload any past scan snapshot with one click.

---

## How the AI Model Was Trained and Validated (Hybrid Dataset Approach)

To perform reliably beyond classroom examples, the AI engine combines **synthetic risk scenarios** with **independently verified real-world Terraform findings**.

### 1. Synthetic Training Foundation
A scenario generator produced **1,500 synthetic examples**: 1,050 standard cases, 225 **contextually elevated** cases (moderate warnings pushed to Critical in public production), and 225 **contextually demoted** cases (severe warnings lowered inside isolated sandboxes). On held-out synthetic tests (364 samples), the **Full-Context XGBoost** model reached **0.8188 Macro F1** and perfect top-10 ranking (**1.0000 NDCG@10**), outperforming a **SAST-Only Baseline** (**0.5628 Macro F1**) limited to scanner fields alone.

### 2. Real Repository Collection, Human Review, and Hybrid Fusion
Pure synthetic models struggle on real repositories because open-source Terraform code lacks deployment tags. To bridge this gap, the project executed a real-world data pipeline:
- **Public Repositories:** Six AWS Terraform repositories (873 `.tf` files) were collected—one intentionally vulnerable project (**TerraGoat**) and five production-style modules (**IAM, RDS, Security Groups, S3 Buckets, and VPC**).
- **Checkov Extraction:** Scanning them with Checkov v3.3.29 yielded **1,146 real failed checks**, normalized into the 16-feature format with missing context explicitly marked unknown.
- **Dual-Reviewer Human Labelling:** Two independent reviewers assigned priority labels (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) with written rationale rather than copying scanner defaults. Across 180 completed reviews, initial agreement reached **83.33%**, with all 30 disagreements settled by expert adjudication. The remaining 966 unreviewed findings were excluded from training.
- **Hybrid Dataset:** Combining 1,500 synthetic findings with 180 verified real findings produced a validated **1,680-record hybrid dataset**.

### 3. Controlled Evaluation on Unseen Repositories
To prevent data leakage, real findings were split strictly by whole repository (**Leave-Repositories-Out**): four repositories (116 real findings) supported hybrid training, while two completely unseen repositories—**S3 Bucket** and **VPC** (64 real findings)—were held out strictly for testing.

| Experiment | Training Data | Test Data | Full-Context Macro F1 | SAST-Only Macro F1 | Top-10 Ranking (NDCG@10) |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **Exp A: Synthetic Baseline** | Synthetic (1,136) | Synthetic Held-Out (364) | **0.8188** | 0.5628 | 1.0000 |
| **Exp B: Zero-Shot Transfer** | Synthetic Only (1,136) | Unseen Real Repos (64) | **0.1684** | 0.2645 | 0.1897 |
| **Exp C: Hybrid Adaptation** | Synthetic + Real Train (1,252) | Unseen Real Repos (64) | **0.2729** | 0.1386 | **0.2880** |

These controlled experiments demonstrated two clear findings:
- **Real data prevents transfer collapse:** Adding 116 real training examples lifted unseen-repository **Macro F1 by +62.1%** (0.1684 to 0.2729) and **top-10 ranking quality NDCG@10 by +51.8%** (0.1897 to 0.2880).
- **Context remains vital:** Under hybrid training, Full-Context XGBoost nearly doubled the Macro F1 of the SAST-only model (**0.2729 vs. 0.1386**).

All experimental benchmarks, dataset distributions, confusion matrices, and ranking curves are integrated live inside the dashboard's **Research Analytics & Benchmarks** tab for transparent end-to-end inspection.
