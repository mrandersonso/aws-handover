# aws-handover

A read-only handover report for an AWS account you have just inherited.

The team that built it has left. You have the logins and a few documents. aws-handover reads the
account and tells you what runs where, what it costs, what is risky right now, and what it looks
like, so you can take over safely in your first week.

**Status: work in progress.** Only `check` works today. The scan and report are being built.

## What it will report

1. **What's running:** every enabled region, and the resources in each.
2. **What it costs:** the last three months by service, from Cost Explorer.
3. **Takeover risks, worst first:** root user without MFA, access keys of people who left,
   logging switched off, alerts going to old email addresses, certificates and domains about to
   expire, missing backups, servers open to the internet.
4. **A diagram:** networks, compute, data stores and entry points, as Mermaid (shows on GitHub)
   and draw.io (editable).
5. **A first-week runbook:** what to secure, document and hand over, in order.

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
```

`check` shows which account and identity you are using, and warns if that login could change
things. aws-handover still only reads. If you want a login that cannot write at all, create the
optional role in [`iam/readonly-role.yaml`](iam/readonly-role.yaml) (AWS-managed SecurityAudit and
ViewOnlyAccess policies only) and run under it.

## Development

```bash
make install   # editable install plus ruff, pytest and moto
make lint
make test      # uses moto and stubs; never touches a real AWS account
```

## License

Copyright 2026 Anderson So. Licensed under the Apache License 2.0; see [LICENSE](LICENSE).

Built by [Anderson So](https://www.andersonso.com).
