# AWS Cost & Security Guardian

![CI](https://github.com/ChampOP008/aws-cost-security-guardian/actions/workflows/ci.yml/badge.svg)

A serverless scanner that checks an AWS account every morning for **wasted spend** and **risky settings**, saves each scan in DynamoDB, emails a ranked summary through SNS, and exposes the latest results over an IAM-protected HTTP API.

It automates the checks a Cloud Analyst would otherwise do by hand: SSH open to the internet, volumes left behind after instances are deleted, and instances nobody owns.

## Architecture

```mermaid
flowchart LR
    eb[EventBridge<br/>daily 09:00 IST] --> scan[Lambda: scanner<br/>Python 3.12 · arm64]
    scan -- Describe* / GetMetricStatistics<br/>read-only --> aws[(EC2 · EBS · EIP<br/>Security Groups · CloudWatch)]
    scan -- PutItem --> ddb[(DynamoDB<br/>findings · 30-day TTL)]
    scan -- Publish --> sns[SNS topic] --> mail[Email alert]
    user((Engineer)) -- SigV4 --> apigw[API Gateway HTTP API<br/>GET /findings] --> api[Lambda: api] -- Query --> ddb
    scan -. Errors alarm .-> sns
```

## Screenshots

**The real scanner run against a simulated AWS account.** `scripts/local_demo.py` uses [moto](https://github.com/getmoto/moto) to create an account with deliberately bad resources, then runs the same Lambda handlers that run in AWS: the daily scan summary, the SNS alert email, and the `GET /findings` API.

![Local demo output](docs/screenshots/local-demo.png)

**CI on GitHub Actions.** Unit tests plus Terraform fmt, validate and a Checkov security scan.

![GitHub Actions run](docs/screenshots/ci-pipeline.png)

**Test suite.**

![pytest](docs/screenshots/tests.png)

**On my portfolio:** [abhay-naik-portfolio.netlify.app](https://abhay-naik-portfolio.netlify.app/#projects)

![Portfolio card](docs/screenshots/portfolio-card.png)

## What it checks

| Check | Category | Severity | Why it matters |
|---|---|---|---|
| SSH, RDP, MySQL, Postgres, Redis or MongoDB open to `0.0.0.0/0` or `::/0` | Security | HIGH | The most common way cloud servers get compromised |
| Unencrypted EBS volumes | Security | MEDIUM | Required by most compliance frameworks |
| Unattached EBS volumes | Cost | MEDIUM | Billed every month while attached to nothing; reports $/month |
| Idle EC2 (avg CPU < 5% over 14 days) | Cost | MEDIUM | Candidates to downsize or stop |
| Unassociated Elastic IPs | Cost | LOW | Each public IPv4 costs $3.65/month |
| Instances missing `Owner`, `Environment`, `CostCenter` tags | Governance | LOW | Untagged spend can't be allocated to a team |

Every check is **read-only**. The scanner can describe resources but cannot change or delete anything.

Example alert:

```
AWS Guardian scan for ap-south-1
6 findings: 1 high, 3 medium, 2 low
Estimated avoidable spend: $19.65/month

[HIGH] sg-0a1b2c: SSH (port 22) is open to 0.0.0.0/0 on legacy-web
[MEDIUM] vol-09f8e7: 100 GiB gp3 volume is not attached to any instance (~$8.00/mo)
[MEDIUM] i-0123ab: m5.large averaged 1.8% CPU over 14 days; consider downsizing or stopping it
...
```

## Engineering highlights

- **Testable by design.** Checks take boto3 clients as arguments, so the test suite runs against [moto](https://github.com/getmoto/moto) mocks with no AWS account.
- **Least-privilege IAM.** Two roles: the scanner can only `Describe*`, write to one table and publish to one topic; the API can only `Query` one table.
- **Secure API.** `GET /findings` needs SigV4-signed requests (`AWS_IAM` auth) and is rate-limited at the stage.
- **Cheap to run.** Arm64 Lambdas, on-demand DynamoDB, 14-day log retention and a 30-day TTL. A daily scan of a small account stays within the AWS free tier.
- **Watches itself.** A CloudWatch alarm emails the same topic if the scanner Lambda errors.
- **CI.** GitHub Actions runs pytest, `terraform fmt`/`validate` and a Checkov IaC security scan on every push.

## Run the tests

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pytest -v
python scripts/local_demo.py   # full scan against a simulated account, no AWS needed
```

## Deploy

```bash
cd infra
terraform init
terraform apply -var="alert_email=you@example.com"
# confirm the subscription email from AWS, then trigger a first scan:
aws lambda invoke --function-name aws-guardian-scanner out.json && cat out.json
awscurl --service execute-api --region ap-south-1 "$(terraform output -raw findings_url)?severity=HIGH"
```

Remove everything with `terraform destroy`.

## Ideas for next steps

- Scan every enabled region and every account in an AWS Organization (assume a role per account)
- More checks: public S3 buckets, IAM users without MFA, old access keys, gp2 → gp3 savings
- Optional auto-remediation behind an approval step (for example, snapshot then delete a volume)
- Send alerts to Slack as well as email
