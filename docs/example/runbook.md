# First-week runbook: AWS account 123456789012

From aws-handover 0.4.1, 2026-12-18 00:04 UTC. Details for every step are in `report.md`.

## Day 1: lock the doors

_Someone who left could still get in, or the public already can._

- [ ] Turn off public access to databases: RDS app-db in us-east-1.
- [ ] Close internet access to sensitive ports: security group sg-91f0f8808a068b709 (web) in us-east-1.

## Days 2 and 3: make sure you will hear about problems

_Logs, alarms and AWS notices must reach the new team, not people who left._

- [ ] Create a multi-region CloudTrail trail that writes to a bucket the new owner controls.
- [ ] Set a security contact that the new team reads.
- [ ] Point alarm notifications at the new team: old-oncall@example.com in us-east-1.

## Week 1: protect the data

_Backups and the remaining loose credentials and rules._

- [ ] Turn on point-in-time recovery for tables, or confirm AWS Backup covers them: DynamoDB sessions in us-east-1.
- [ ] Turn on S3 Block Public Access for the whole account; if a bucket must stay public, settle that first.

## Week 1: write it down and hand over

_So the next person never has to start from zero again._

- [ ] Store the root email, password and MFA recovery codes in the company's password manager, owned by a role rather than a person.
- [ ] Name an owner for each way in from the internet: DNS zone example.com; CloudFront www.example.com; load balancer web-alb.
- [ ] Record a cost baseline from the Billing console and set an AWS Budgets alert.
- [ ] Keep this report, the diagram and this runbook with the account's documentation.
- [ ] Re-run aws-handover in 30 days and compare with this report.
