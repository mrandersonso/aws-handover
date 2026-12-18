# AWS handover report

> **Published example.** A real scan of a throwaway demo account (Terraform in `demo/`), edited only to be safe to publish: account-wide findings (CloudTrail, IAM users, root user, contacts, account settings) were removed because they describe the account owner's real setup, so sections they would fill show nothing; the account number, public IP addresses and database endpoint are replaced; `inventory.json` is not published. Cost shows 0.00 because the demo had run for a few hours and Cost Explorer lags about a day.

- **Account:** 123456789012
- **Scanned as:** arn:aws:iam::123456789012:user/aws-handover-readonly
- **Generated:** 2026-12-18 06:18 UTC by aws-handover 0.4.2
- **Regions scanned:** 17
- **Regions in use:** 1 (us-east-1)
- **Regions with nothing deployed:** 16 (ap-northeast-1, ap-northeast-2, ap-northeast-3, ap-south-1, ap-southeast-1, ap-southeast-2, ca-central-1, eu-central-1, eu-north-1, eu-west-1, eu-west-2, eu-west-3, sa-east-1, us-east-2, us-west-1, us-west-2; only the default network AWS creates)
- **Resources found:** 31, plus 82 default network item(s): the default VPCs, subnets and security groups AWS creates in every region; they are kept in `inventory.json`, not listed here
- **Takeover risks:** 3 high, 1 medium; 0 item(s) to confirm
- **Gaps:** 0 collector or check run(s) could not complete (see the end)

> Read-only scan: nothing in the account was changed, and no stored data (objects, secrets, parameters, logs) was read. This report contains account details: keep it with the account owner.

## Takeover risks

Worst first. aws-handover changes nothing: each fix is for a person to decide and do.

| Severity | Risk | Resource | Region | Detail | What to do |
|---|---|---|---|---|---|
| **high** | Database has no automated backups | RDS shop-db | us-east-1 | Backup retention is 0 days, so there is no point-in-time restore. | Set a backup retention period (7 days or more). |
| **high** | Database accepts connections from the internet | RDS shop-db | us-east-1 | Engine postgres; endpoint shop-db.abcdefghijkl.us-east-1.rds.amazonaws.com. | Turn off public access unless something outside AWS really needs it; then limit its security group to known addresses. |
| **high** | Open to the internet: SSH (22) | security group sg-03c092ad25f4c10f5 (shop-web) | us-east-1 | Attached to running network interfaces. | Limit these rules to known addresses, or reach the servers through SSM Session Manager or a VPN instead. |
| **medium** | Table has point-in-time recovery off | DynamoDB shop-sessions | us-east-1 | A bad write or delete cannot be rolled back unless AWS Backup covers it. | Turn on point-in-time recovery, or confirm an AWS Backup plan covers it. |

## To confirm

Nothing.

## First-week runbook

The order to take over safely, built from the findings above. `runbook.md` holds the same checklist to copy into a ticket.

### Day 1: lock the doors

_Someone who left could still get in, or the public already can._

- [ ] Turn off public access to databases: RDS shop-db in us-east-1.
- [ ] Close internet access to sensitive ports: security group sg-03c092ad25f4c10f5 (shop-web) in us-east-1.

### Days 2 and 3: make sure you will hear about problems

_Logs, alarms and AWS notices must reach the new team, not people who left._

Nothing to do here from what the scan could see.

### Week 1: protect the data

_Backups and the remaining loose credentials and rules._

- [ ] Turn on automated backups for databases: RDS shop-db in us-east-1.
- [ ] Turn on point-in-time recovery for tables, or confirm AWS Backup covers them: DynamoDB shop-sessions in us-east-1.

### Week 1: write it down and hand over

_So the next person never has to start from zero again._

- [ ] Store the root email, password and MFA recovery codes in the company's password manager, owned by a role rather than a person.
- [ ] Name an owner for each way in from the internet: DNS zone awshandover-demo-shop.com; load balancer shop-alb.
- [ ] Record the cost baseline (0.00 USD in 2026-11) and set an AWS Budgets alert a little above it.
- [ ] Keep this report, the diagram and this runbook with the account's documentation.
- [ ] Re-run aws-handover in 30 days and compare with this report.

## Diagram

Rounded: entry point (DNS, CDN, load balancer, API). Rectangle: compute. Cylinder: data store. Slanted: messaging. Hexagon: outside this account. **Red outline: has a takeover risk** (see above). Arrows come from configuration (DNS records, CloudFront origins, load balancer targets). Links from applications to databases are not visible in configuration, so they are not drawn.

An editable copy is in `diagram.drawio` (open it at app.diagrams.net or in draw.io).

```mermaid
flowchart LR
  classDef risk fill:#fdecea,stroke:#c62828,stroke-width:3px,color:#000
  subgraph g1["DNS and CDN"]
    n2(["awshandover-demo-shop.com (DNS zone)"])
  end
  subgraph g3["Region us-east-1"]
    n9[("DynamoDB shop-sessions")]
    n10[("S3 shop-assets-76541980")]
    n11[/"SQS shop-orders"/]
    subgraph g5["VPC shop-prod (10.20.0.0/16)"]
      n6(["ALB shop-alb"])
      n7["EC2 shop-web x2 (t3.micro)"]
      n8[("RDS shop-db (postgres 18.3)")]
    end
  end
  n2 -->|"api.awshandover-demo-shop.com"| n6
  n6 --> n7
  class n9,n7,n8 risk
```

## At a glance

| Service | Resources | Where |
|---|---|---|
| vpc | 17 | us-east-1 |
| ec2 | 7 | us-east-1 |
| elb | 2 | us-east-1 |
| dynamodb | 1 | us-east-1 |
| rds | 1 | us-east-1 |
| route53 | 1 | global |
| s3 | 1 | us-east-1 |
| sqs | 1 | us-east-1 |

## Cost

Unblended cost in USD, last three full months and this month so far (2026-09-01 to 2026-12-18). Reading it took 1 Cost Explorer request(s), about $0.01.

| Service | 2026-09 | 2026-10 | 2026-11 | 2026-12 (to date) |
|---|---|---|---|---|
| **Total** | **0.00** | **0.00** | **0.00** | **0.00** |

No spend was recorded in any region over the whole period.

## Inventory

### global

#### route53 hosted-zone (1)

| Name | ID | private | records |
|---|---|---|---|
| awshandover-demo-shop.com | Z03926873UCZMRXT2VE62 | False | 3 |

### us-east-1

#### dynamodb table (1)

| Name | ID | billing | items | size_bytes |
|---|---|---|---|---|
| shop-sessions | arn:aws:dynamodb:us-east-1:123456789012:table/shop-sessions | PAY_PER_REQUEST | 0 | 0 |

#### ec2 elastic-ip (3)

| Name | ID | attached_to | managed_by | public_ip |
|---|---|---|---|---|
|  | eipalloc-00e67ff717963b089 | eni-0aa198ce637477831 | AWS (rds) | 192.0.2.1 |
|  | eipalloc-01a529aadd1957f09 | eni-0094011f82969744d | AWS (alb) | 192.0.2.3 |
|  | eipalloc-03265ec4e6cc98410 | eni-0377c65eaadfb58dc | AWS (alb) | 192.0.2.2 |

#### ec2 instance (2)

| Name | ID | type | state | vpc | private_ip | public_ip |
|---|---|---|---|---|---|---|
| shop-web | i-01bfad52487e76d72 | t3.micro | running | vpc-050404727c49e3602 | 10.20.11.46 |  |
| shop-web | i-0d214edd282f6d9d2 | t3.micro | running | vpc-050404727c49e3602 | 10.20.10.214 |  |

#### ec2 volume (2)

| Name | ID | size_gb | type | state | encrypted | attached_to |
|---|---|---|---|---|---|---|
|  | vol-065516cf34f723aa2 | 8 | gp3 | in-use | False | i-0d214edd282f6d9d2 |
|  | vol-0cda1ae0db9e94ec0 | 8 | gp3 | in-use | False | i-01bfad52487e76d72 |

#### elb load-balancer (1)

| Name | ID | dns | scheme | type | vpc |
|---|---|---|---|---|---|
| shop-alb | arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/shop-alb/f33d77725bffd6b6 | shop-alb-1130576690.us-east-1.elb.amazonaws.com | internet-facing | application | vpc-050404727c49e3602 |

#### elb target-group (1)

| Name | ID | target_type | port |
|---|---|---|---|
| shop-web | arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/shop-web/bf68bca1772eb374 | instance | 80 |

#### rds db-instance (1)

| Name | ID | engine | class | multi_az | storage_gb | public | encrypted |
|---|---|---|---|---|---|---|---|
| shop-db | shop-db | postgres 18.3 | db.t3.micro | False | 20 | True | True |

#### s3 bucket (1)

| Name | ID | created |
|---|---|---|
| shop-assets-76541980 | shop-assets-76541980 | 2026-12-18 01:27:44+00:00 |

#### sqs queue (1)

| Name | ID |
|---|---|
| shop-orders | https://sqs.us-east-1.amazonaws.com/123456789012/shop-orders |

#### vpc security-group (5)

| Name | ID | vpc | inbound_rules |
|---|---|---|---|
| default | sg-0025d9615172b89f3 | vpc-050404727c49e3602 | 1 |
| default | sg-03102e3403eba6b33 | vpc-0f8fb01cd096d0738 | 1 |
| shop-alb | sg-0b871c820d3a6789d | vpc-050404727c49e3602 | 1 |
| shop-db | sg-05b14c1301e96e2a0 | vpc-050404727c49e3602 | 0 |
| shop-web | sg-03c092ad25f4c10f5 | vpc-050404727c49e3602 | 2 |

#### vpc subnet (10)

| Name | ID | vpc | cidr | az | public_ip_on_launch |
|---|---|---|---|---|---|
|  | subnet-047f3de33467c78df | vpc-0f8fb01cd096d0738 | 172.31.0.0/20 | us-east-1a | True |
|  | subnet-08cf6b7a648c2d30e | vpc-0f8fb01cd096d0738 | 172.31.80.0/20 | us-east-1b | True |
|  | subnet-0af2d68bc09621ef8 | vpc-0f8fb01cd096d0738 | 172.31.16.0/20 | us-east-1c | True |
|  | subnet-0d4698bf718266239 | vpc-0f8fb01cd096d0738 | 172.31.64.0/20 | us-east-1f | True |
|  | subnet-0eecf167fbcdcc588 | vpc-0f8fb01cd096d0738 | 172.31.32.0/20 | us-east-1d | True |
|  | subnet-0ef667d574b8dd7ef | vpc-0f8fb01cd096d0738 | 172.31.48.0/20 | us-east-1e | True |
| shop-private-1 | subnet-0fe7513f54f36cc68 | vpc-050404727c49e3602 | 10.20.10.0/24 | us-east-1a | False |
| shop-private-2 | subnet-04e8a49ad7c429bb8 | vpc-050404727c49e3602 | 10.20.11.0/24 | us-east-1b | False |
| shop-public-1 | subnet-03b0d80dd43f43479 | vpc-050404727c49e3602 | 10.20.0.0/24 | us-east-1a | False |
| shop-public-2 | subnet-0916e78adef2d526c | vpc-050404727c49e3602 | 10.20.1.0/24 | us-east-1b | False |

#### vpc vpc (2)

| Name | ID | cidr | default |
|---|---|---|---|
|  | vpc-0f8fb01cd096d0738 | 172.31.0.0/16 | True |
| shop-prod | vpc-050404727c49e3602 | 10.20.0.0/16 | False |

## Gaps

None: every collector and check ran in every region.
