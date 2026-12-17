# AWS handover report

- **Account:** 123456789012
- **Scanned as:** arn:aws:sts::123456789012:user/moto
- **Generated:** 2026-12-17 11:43 UTC by aws-handover 0.3.0
- **Regions scanned:** 2
- **Regions in use:** 1 (us-east-1)
- **Regions with nothing deployed:** 1 (eu-west-1; only the default network AWS creates)
- **Resources found:** 26
- **Takeover risks:** 3 high, 2 medium, 1 low; 1 item(s) to confirm
- **Gaps:** 0 collector or check run(s) could not complete (see the end)

> Read-only scan: nothing in the account was changed, and no stored data (objects, secrets, parameters, logs) was read. This report contains account details: keep it with the account owner.

## Takeover risks

Worst first. aws-handover changes nothing: each fix is for a person to decide and do.

| Severity | Risk | Resource | Region | Detail | What to do |
|---|---|---|---|---|---|
| **high** | No CloudTrail trail is logging | CloudTrail | global | Trails: none. Without a logging multi-region trail, API activity older than 90 days is lost and some regions are not recorded at all. | Create one multi-region trail that writes to an S3 bucket the new owner controls. |
| **high** | Database accepts connections from the internet | RDS app-db | us-east-1 | Engine postgres; endpoint app-db.aaaaaaaaaa.us-east-1.rds.amazonaws.com. | Turn off public access unless something outside AWS really needs it; then limit its security group to known addresses. |
| **high** | Open to the internet: SSH (22) | security group sg-410a693dedf58553d (web) | us-east-1 | Attached to running network interfaces. | Limit these rules to known addresses, or reach the servers through SSM Session Manager or a VPN instead. |
| **medium** | Table has point-in-time recovery off | DynamoDB sessions | us-east-1 | A bad write or delete cannot be rolled back unless AWS Backup covers it. | Turn on point-in-time recovery, or confirm an AWS Backup plan covers it. |
| **medium** | S3 Block Public Access is not fully on for the account | S3 account settings | global | Any bucket can be made public by a policy or ACL change. | Turn it on for the whole account unless a bucket must stay public; any public bucket is listed as its own risk. |
| **low** | No security contact is set | security contact | global | AWS security notices (abuse reports, exposed keys) go only to the root email. | Set a security contact that the new team reads. |

## To confirm

Not faults, but the new owner must confirm each: who receives mail and alerts, and who holds what.

| Item | Where | Region | Detail | What to do |
|---|---|---|---|---|
| Alerts go to old-oncall@example.com | SNS email subscription | us-east-1 | Topics: prod-alarms. | If this is a former team member, alerts reach no one: point them at the new team. |

## Diagram

Rounded: entry point (DNS, CDN, load balancer, API). Rectangle: compute. Cylinder: data store. Slanted: messaging. Hexagon: outside this account. **Red outline: has a takeover risk** (see above). Arrows come from configuration (DNS records, CloudFront origins, load balancer targets). Links from applications to databases are not visible in configuration, so they are not drawn.

An editable copy is in `diagram.drawio` (open it at app.diagrams.net or in draw.io).

```mermaid
flowchart LR
  classDef risk fill:#fdecea,stroke:#c62828,stroke-width:3px,color:#000
  subgraph g1["DNS and CDN"]
    n2(["example.com (DNS zone)"])
    n3(["CloudFront www.example.com"])
  end
  subgraph g4["Region us-east-1"]
    n9[("RDS app-db (postgres 9.3.3)")]
    n10[("DynamoDB sessions")]
    n11[("S3 site-assets")]
    n12[/"SQS orders"/]
    n13[/"SNS prod-alarms"/]
    subgraph g6["VPC prod (10.0.0.0/16)"]
      n7(["ALB web-alb"])
      n8["EC2 web x2 (t3.small)"]
    end
  end
  subgraph g14["Outside this account"]
    n15{{"old-host.example.net"}}
  end
  n2 -->|"api.example.com"| n7
  n2 -->|"www.example.com"| n3
  n3 -->|"origin"| n7
  n3 -->|"origin"| n11
  n3 -->|"origin"| n15
  n7 --> n8
  class n9,n10,n8 risk
```

## At a glance

| Service | Resources | Where |
|---|---|---|
| vpc | 13 | us-east-1 |
| ec2 | 4 | us-east-1 |
| elb | 2 | us-east-1 |
| cloudfront | 1 | global |
| dynamodb | 1 | us-east-1 |
| rds | 1 | us-east-1 |
| route53 | 1 | global |
| s3 | 1 | us-east-1 |
| sns | 1 | us-east-1 |
| sqs | 1 | us-east-1 |

## Cost

Cost was not collected (`--no-cost`).

## Inventory

### global

#### cloudfront distribution (1)

| Name | ID | aliases | enabled | origins |
|---|---|---|---|---|
| olixa77zqz9v4.cloudfront.net | H47JTHU27LVF0 | www.example.com | True | web-alb-1.us-east-1.elb.amazonaws.com,site-assets.s3.amazonaws.com,old-host.example.net |

#### route53 hosted-zone (1)

| Name | ID | private | records |
|---|---|---|---|
| example.com | OF77OEPJEUO1B7BGPU62UT | False | 4 |

### us-east-1

#### dynamodb table (1)

| Name | ID | billing | items | size_bytes |
|---|---|---|---|---|
| sessions | arn:aws:dynamodb:us-east-1:123456789012:table/sessions | PAY_PER_REQUEST | 0 | 0 |

#### ec2 instance (2)

| Name | ID | type | state | vpc | private_ip | public_ip |
|---|---|---|---|---|---|---|
| web | i-65989d01e2b916694 | t3.small | running | vpc-9429c47a1813ab1f2 | 10.0.1.5 |  |
| web | i-be5487231cedc57ef | t3.small | running | vpc-9429c47a1813ab1f2 | 10.0.1.4 |  |

#### ec2 volume (2)

| Name | ID | size_gb | type | state | encrypted | attached_to |
|---|---|---|---|---|---|---|
|  | vol-3d2a45270c2146ca2 | 8 | gp2 | in-use | False | i-65989d01e2b916694 |
|  | vol-ccaf92c6cc5231d7c | 8 | gp2 | in-use | False | i-be5487231cedc57ef |

#### elb load-balancer (1)

| Name | ID | dns | scheme | type | vpc |
|---|---|---|---|---|---|
| web-alb | arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web-alb/3dd11f393a59467a | web-alb-1.us-east-1.elb.amazonaws.com |  | application | vpc-9429c47a1813ab1f2 |

#### elb target-group (1)

| Name | ID | target_type | port |
|---|---|---|---|
| web-tg | arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/web-tg/59eb2286229abb25 | instance | 80 |

#### rds db-instance (1)

| Name | ID | engine | class | multi_az | storage_gb | public | encrypted |
|---|---|---|---|---|---|---|---|
| app-db | app-db | postgres 9.3.3 | db.t3.micro | False | 20 | True | False |

#### s3 bucket (1)

| Name | ID | created |
|---|---|---|
| site-assets | site-assets | 2026-12-17 11:43:18+00:00 |

#### sns topic (1)

| Name | ID |
|---|---|
| prod-alarms | arn:aws:sns:us-east-1:123456789012:prod-alarms |

#### sqs queue (1)

| Name | ID |
|---|---|
| orders | https://sqs.us-east-1.amazonaws.com/123456789012/orders |

#### vpc security-group (3)

| Name | ID | vpc | inbound_rules |
|---|---|---|---|
| default | sg-7a057534a31fcd440 | vpc-9429c47a1813ab1f2 | 0 |
| default | sg-cf9141c806616d373 | vpc-67508fb7b1e29272c | 0 |
| web | sg-410a693dedf58553d | vpc-9429c47a1813ab1f2 | 1 |

#### vpc subnet (8)

| Name | ID | vpc | cidr | az | public_ip_on_launch |
|---|---|---|---|---|---|
|  | subnet-09e8e1a93ce4dc0eb | vpc-67508fb7b1e29272c | 172.31.16.0/20 | us-east-1b | True |
|  | subnet-27f158d32c1c114d7 | vpc-67508fb7b1e29272c | 172.31.64.0/20 | us-east-1e | True |
|  | subnet-4bc04884353d1d810 | vpc-67508fb7b1e29272c | 172.31.32.0/20 | us-east-1c | True |
|  | subnet-6599f824afd6c3e50 | vpc-67508fb7b1e29272c | 172.31.80.0/20 | us-east-1f | True |
|  | subnet-810cf0938596aad18 | vpc-9429c47a1813ab1f2 | 10.0.2.0/24 | us-east-1b | False |
|  | subnet-91d253b552e4d9eb7 | vpc-67508fb7b1e29272c | 172.31.48.0/20 | us-east-1d | True |
|  | subnet-ca4722dab1391b3d7 | vpc-67508fb7b1e29272c | 172.31.0.0/20 | us-east-1a | True |
|  | subnet-dbc85717681bf2231 | vpc-9429c47a1813ab1f2 | 10.0.1.0/24 | us-east-1a | False |

#### vpc vpc (2)

| Name | ID | cidr | default |
|---|---|---|---|
|  | vpc-67508fb7b1e29272c | 172.31.0.0/16 | True |
| prod | vpc-9429c47a1813ab1f2 | 10.0.0.0/16 | False |

## Gaps

None: every collector and check ran in every region.
