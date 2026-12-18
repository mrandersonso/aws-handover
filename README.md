# aws-handover

A read-only handover report for an AWS account you have just inherited.

The team that built it has left. You have the logins and a few documents. aws-handover reads the
account and tells you what runs where, what it costs, what is risky right now, and what it looks
like, so you can take over safely in your first week.

![Diagram from the example report: DNS to load balancer to two web servers, with risky items outlined red](docs/img/example-diagram.png)

From the same scan, the first lines of its first-week runbook:

```markdown
## Day 1: lock the doors
- [ ] Turn off public access to databases: RDS shop-db in us-east-1.
- [ ] Close internet access to sensitive ports: security group sg-03c092ad25f4c10f5 (shop-web) in us-east-1.
```

**Status: early.** All five parts of the report work. They are tested against simulated
accounts and have been run against real ones.

**See an example:** [a report from a real demo account](docs/example/report.md), with its
[runbook](docs/example/runbook.md) and [editable diagram](docs/example/diagram.drawio). The demo
is a small web shop with four risks planted on purpose, built with the Terraform in
[demo/](demo/) and destroyed the same day. The account number and public addresses are
replaced, and account-wide findings are left out (the note at the top says exactly what changed).

## What it reports

1. **What's running**: every enabled region, and the resources in each. It covers
   EC2 instances, volumes and Elastic IPs; VPCs, subnets, security groups and NAT gateways; load
   balancers and Auto Scaling groups; Lambda, ECS and EKS; RDS, DynamoDB, ElastiCache and MSK;
   SQS, SNS, API Gateway and CloudFormation stacks; and S3, CloudFront and Route 53.
2. **What it costs**: the last three full months and this month so far, by service
   and by region, from Cost Explorer.
3. **Takeover risks, worst first**: root user without MFA or with access keys, users
   and keys idle for 90 days (people who left), console logins without MFA, no multi-region
   CloudTrail, certificates and domains about to expire, databases without backups, DynamoDB
   tables without point-in-time recovery, security groups open to the internet, public databases
   and public S3 buckets. A **To confirm** list shows who receives mail and alerts (alternate
   contacts, email and SMS alarm subscriptions, domain contacts) and who holds the root login, so
   nothing still goes to someone who left.
4. **A diagram**: regions and VPCs, with entry points, compute, data stores and
   messaging inside them. Arrows follow what configuration shows: DNS records to CloudFront, load
   balancers and APIs; CloudFront to its origins; load balancers to the servers, containers and
   functions behind them. Anything with a takeover risk is outlined in red. It comes as Mermaid
   inside the report (GitHub draws it) and as `diagram.drawio` to open and rearrange in draw.io.
5. **A first-week runbook:** a checklist in four stages (lock the doors on day 1; make sure
   you will hear about problems; protect the data; write it down and hand over), built from
   the findings, with the affected resources named in each step.

## Safety

- **It only reads.** Every AWS call passes a guard in the code that allows only calls which read
  configuration (Describe, List, Get, Lookup) and stops the run on anything else. It never
  creates, changes or deletes anything.
- **It never reads your data.** Object contents, secret values, parameter values and log events
  are refused, even though some of those calls have "Get" in their name.
- **No AI and no third parties.** It is plain code. Nothing leaves your machine except calls to
  AWS itself.
- **Reports stay local.** Output goes to `out/`, which git ignores. Reports contain account IDs,
  emails and hostnames, so treat them as confidential.

## Quick start

Needs Python 3.10 or later and credentials for the account. The AWS CLI is optional. AWS
CloudShell has everything already, and no keys touch your laptop.

```bash
pip install git+https://github.com/mrandersonso/aws-handover
aws-handover check --profile my-inherited-account
aws-handover scan --profile my-inherited-account
```

`check` shows which account and identity you are using, and warns if that login could change
things. aws-handover still only reads. If you want a login that cannot write at all, create the
optional role in [`iam/readonly-role.yaml`](iam/readonly-role.yaml) (AWS-managed SecurityAudit and
ViewOnlyAccess policies only) and run under it.

`scan` reads every enabled region and writes four files to `out/`: `report.md` (the handover
report, runbook and diagram included), `runbook.md` (the checklist alone, to copy into a ticket),
`diagram.drawio` (the diagram, editable) and `inventory.json` (everything it found, for your own
tooling). Options:

- `--regions us-east-1,eu-west-1` scans only those regions.
- `--no-cost` skips Cost Explorer. AWS charges $0.01 per Cost Explorer request; a normal run makes
  one or two, and the report says how many it made.
- `--out folder` writes somewhere other than `out/`.

If the login cannot read something, the scan carries on and the report lists what it could not
see under **Gaps**, so a partial view is never mistaken for a full one. Cost needs
`ce:GetCostAndUsage`, and Cost Explorer must have been opened once in the billing console.

## Development

```bash
make install   # editable install plus ruff, pytest and moto
make lint
make test      # uses moto and stubs; never touches a real AWS account
```

## License

Copyright 2026 Anderson So. Licensed under the Apache License 2.0; see [LICENSE](LICENSE).

Built by [Anderson So](https://www.andersonso.com).
