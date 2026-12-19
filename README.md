# aegis-pulse-devsecops
AegisPulse — DevSecOps Cloud Command &amp; Incident Lab (HTML/CSS/JS, Python, AWS Serverless, CloudFront OAC, Pylint &amp; SonarQube)
# AegisPulse — Serverless Incident Tracking & DevSecOps Pipeline

AegisPulse is a serverless incident-tracking dashboard deployed in AWS (eu-west-1) using Amazon S3, Amazon CloudFront, Amazon API Gateway, AWS Lambda (Python 3.13), Amazon DynamoDB, AWS CodePipeline, AWS CodeBuild, AWS IAM, and Amazon CloudWatch. Every push to GitHub main triggers an automated build running Pylint (10.00/10), unit tests, SonarQube Cloud scanning, Lambda deployment, S3 frontend sync, and CloudFront cache invalidation. Verified live with HTTP 200 responses on both the frontend and /health API, plus end-to-end registration, login token issuance, and incident CRUD operations.

AegisPulse is a serverless IT incident-tracking dashboard and automated DevSecOps CI/CD pipeline built and deployed on **AWS (`eu-west-1`)**. Users can register, authenticate with signed Bearer tokens, and report, filter, update, or remove operational incidents (`SEV-1` to `SEV-3`, `OPEN` / `MITIGATED`) through a static web dashboard backed by serverless AWS services.

---

## Live Endpoints

| Component | URL |
| :--- | :--- |
| **Frontend (CloudFront)** | https://dfvc0kziuc47e.cloudfront.net |
| **Backend API (API Gateway)** | https://twr0lsjb01.execute-api.eu-west-1.amazonaws.com |
| **Health Check** | https://twr0lsjb01.execute-api.eu-west-1.amazonaws.com/health |

---

## Architecture Diagram

```text
+-----------------------------------------------------------------------+
|                        Developer & Source Control                     |
|  Local Repo (~/projects/aegis-pulse-devsecops) ──► GitHub (main)    |
+-----------------------------------+-----------------------------------+
                                    | Source Trigger
                                    ▼
+-----------------------------------------------------------------------+
|                    CI/CD & DevSecOps (eu-west-1)                      |
|  AWS CodePipeline ──► AWS CodeBuild (aegis-pulse-build)               |
|         ├── INSTALL: Python 3.13, pylint, sonar-scanner-cli         |
|         ├── PRE_BUILD: pylint (--fail-under=10) + unittest (3 tests)  |
|         ├── BUILD: sonar-scanner ──► SonarQube Cloud                  |
|         │          ──► zip & update Lambda (aegis-pulse-api)         |
|         │          ──► aws s3 sync ./frontend s3://aegis-pulse-...   |
|         └── POST_BUILD: CloudFront invalidation (E1C0KKV4ZZU85U)      |
+-----------------------------------+-----------------------------------+
                                    | Deploys Artifacts
                                    ▼
+-----------------------------------------------------------------------+
|                  Runtime Stack (AWS eu-west-1 + Edge)                 |
|                                                                       |
|  Browser ──► CloudFront (E1C0KKV4ZZU85U) ──► S3 Bucket               |
|               ([https://dfvc0kziuc47e.cloudfront.net](https://dfvc0kziuc47e.cloudfront.net))                  |
|                                                                       |
|  Browser / CLI ──► API Gateway (twr0lsjb01.execute-api.eu-west-1)     |
|                       │                                               |
|                       ▼                                               |
|                  Lambda (aegis-pulse-api, Python 3.13)                |
|                       │                                               |
|                       ▼                                               |
|                  DynamoDB (aegis-pulse-data)                          |
|                                                                       |
|  Observability & Access: Amazon CloudWatch Logs + AWS IAM Roles       |
+-----------------------------------------------------------------------+


Tech Stack & AWS Services Used
Frontend: HTML, CSS, JavaScript (frontend/index.html, styles.css, app.js)
Static Hosting & CDN: Amazon S3 (aegis-pulse-frontend-eu-west-1) + Amazon CloudFront (E1C0KKV4ZZU85U)
API & Serverless Compute: Amazon API Gateway + AWS Lambda (aegis-pulse-api, Python 3.13)
Database: Amazon DynamoDB (aegis-pulse-data) storing users and incidents with PK/SK keys
CI/CD Orchestration: AWS CodePipeline + AWS CodeBuild (aegis-pulse-build) triggered from GitHub (main)
Code Quality & Security: Pylint (10.00/10 threshold), Python unittest, and SonarQube Cloud (avinashnci_aegis-pulse-devsecops)
Observability & Permissions: Amazon CloudWatch Logs and AWS IAM service roles

aegis-pulse-devsecops/
├── backend/
│   ├── lambda_function.py       # AWS Lambda handler & API routes
│   └── test_lambda_function.py  # Automated unit tests
├── frontend/
│   ├── index.html               # Dashboard UI
│   ├── styles.css               # Styling
│   └── app.js                   # API integration & auth handling
├── buildspec.yml                # AWS CodeBuild CI/CD pipeline specification
├── sonar-project.properties     # SonarQube Cloud configuration
└── README.md
API Reference

Base URL: https://twr0lsjb01.execute-api.eu-west-1.amazonaws.com

Method	Endpoint	Auth	Description
GET	/health	None	Returns API status, region (eu-west-1), and DynamoDB table name
POST	/register	None	Creates a user account (username, password, role) and returns a token
POST	/login	None	Authenticates a user and returns a signed Bearer token
GET	/incidents	None	Lists all incidents stored in aegis-pulse-data
POST	/incidents	Bearer Token	Creates a new incident (title, service, severity, status)
PATCH	/incidents	Bearer Token	Updates an incident status by sort key (sk)
DELETE	/incidents	Bearer Token	Deletes an incident by sort key (sk)
Quick Verification Commands
API="[https://twr0lsjb01.execute-api.eu-west-1.amazonaws.com](https://twr0lsjb01.execute-api.eu-west-1.amazonaws.com)"

# 1. Health check
curl -s "$API/health" && echo ""

# 2. Frontend check
curl -I -s "[https://dfvc0kziuc47e.cloudfront.net](https://dfvc0kziuc47e.cloudfront.net)" | head -n 5

# 3. Register & log in (example test account)
curl -s -X POST "$API/register" \
  -H "Content-Type: application/json" \
  -d '{"username":"demo_user","password":"ChangeMe123!","role":"admin"}'

TOKEN=$(curl -s -X POST "$API/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"demo_user","password":"ChangeMe123!"}' \
  | python3 -c "import sys, json; print(json.load(sys.stdin).get('token',''))")

# 4. Create & list incidents
curl -s -X POST "$API/incidents" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"title":"API latency spike","service":"aegis-pulse-api","severity":"SEV-2","status":"OPEN"}'

curl -s "$API/incidents" | python3 -m json.tool
DevSecOps Pipeline (buildspec.yml)

Every push to main triggers AWS CodePipeline → AWS CodeBuild (aegis-pulse-build):

INSTALL: Selects Python 3.13, installs pylint, and downloads/extracts sonar-scanner-cli into /usr/local/sonar-scanner.
PRE_BUILD: Runs pylint --fail-under=10 --max-returns=10 backend/lambda_function.py and python3 -m unittest discover -s backend -p "test_*.py".
BUILD: Runs sonar-scanner against SonarQube Cloud, packages backend/lambda_function.py to update aegis-pulse-api, and syncs ./frontend to s3://aegis-pulse-frontend-eu-west-1.
POST_BUILD: Invalidates CloudFront distribution E1C0KKV4ZZU85U (/*) so users immediately receive the latest frontend.

Latest verified build: aegis-pulse-build:c136f0fc-f803-4223-9459-93733aa2b3b6 (SUCCEEDED).

Key Learnings & Troubleshooting Notes
Reliable CLI installation: Pinned SONAR_SCANNER_VERSION and validated the zip download with curl -fsSLo in buildspec.yml to resolve unzip exit status 9 errors during INSTALL.
Linting & test gating: Configured --max-returns=10 alongside --fail-under=10 to unblock PRE_BUILD (10.00/10 score) while verifying unit tests pass before deployment.
Debugging with CloudWatch & AWS CLI: Used aws codebuild list-builds-for-project, batch-get-builds, and aws logs tail /aws/codebuild/aegis-pulse-build to isolate failures quickly.
End-to-end validation: Verified /health (200), CloudFront (HTTP/2 200), account registration (201), Bearer token issuance, and DynamoDB incident creation/listing.
Planned Improvements
Restrict CORS (access-control-allow-origin) from * to https://dfvc0kziuc47e.cloudfront.net.
Enforce -Dsonar.qualitygate.wait=true in buildspec.yml so failed SonarQube Cloud quality gates block deployment.
Refactor _route_request in backend/lambda_function.py to reduce return statements and remove the --max-returns=10 flag.
Expand unit tests for register, login, RBAC checks, and 401/403/400 error paths.
Normalize role input (.lower()) and decide whether GET /incidents should require a Bearer token.
Define AWS infrastructure using IaC (AWS SAM or Terraform).
---

### Push It to GitHub

Run these commands inside your repository folder:

```bash
cd ~/projects/aegis-pulse-devsecops
git add README.md
git commit -m "Add complete README with architecture, API reference, and learnings"
git push



