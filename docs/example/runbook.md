# First-week runbook: AWS account 123456789012

> **Published example.** A real scan of a throwaway demo account (Terraform in `demo/`), edited only to be safe to publish: account-wide findings (CloudTrail, IAM users, root user, contacts, account settings) were removed because they describe the account owner's real setup, so sections they would fill show nothing; the account number, public IP addresses and database endpoint are replaced; `inventory.json` is not published. Cost shows 0.00 because the demo had run for a few hours and Cost Explorer lags about a day.

From aws-handover 0.4.2, 2026-12-18 06:18 UTC. Details for every step are in `report.md`.

## Day 1: lock the doors

_Someone who left could still get in, or the public already can._

- [ ] Turn off public access to databases: RDS shop-db in us-east-1.
- [ ] Close internet access to sensitive ports: security group sg-03c092ad25f4c10f5 (shop-web) in us-east-1.

## Days 2 and 3: make sure you will hear about problems

_Logs, alarms and AWS notices must reach the new team, not people who left._

Nothing to do here from what the scan could see.

## Week 1: protect the data

_Backups and the remaining loose credentials and rules._

- [ ] Turn on automated backups for databases: RDS shop-db in us-east-1.
- [ ] Turn on point-in-time recovery for tables, or confirm AWS Backup covers them: DynamoDB shop-sessions in us-east-1.

## Week 1: write it down and hand over

_So the next person never has to start from zero again._

- [ ] Store the root email, password and MFA recovery codes in the company's password manager, owned by a role rather than a person.
- [ ] Name an owner for each way in from the internet: DNS zone awshandover-demo-shop.com; load balancer shop-alb.
- [ ] Record the cost baseline (0.00 USD in 2026-11) and set an AWS Budgets alert a little above it.
- [ ] Keep this report, the diagram and this runbook with the account's documentation.
- [ ] Re-run aws-handover in 30 days and compare with this report.
