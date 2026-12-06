# When a Secret Leaks, Disable the Identity Behind It

## The third line of defense: from finding the secret to switching off the account it belongs to

Most secrets programs stop at detection and a ticket. Mine had two lines of defense for a while. A guardrail that blocks a secret at push time, before it enters history. And a full-history sweep that walks every repository with the same detectors, because anything already committed has to be treated as exposed. Every finding became a ticket and a page, because a finding in a dashboard nobody watches changes nothing.

That setup finds secrets well. It still had a hole, and the hole was time.

## The gap between found and fixed

When the sweep finds a credential in a repository path, the response everyone reaches for is rotation. Rotate the key, revoke the token, delete the line. All correct, and all slower than the exposure. Rotation runs through an owner, a change window, a deployment. Meanwhile the leaked credential still works, and if that credential is tied to a human identity, the account behind it is still fully alive: sessions, tokens, mailbox, VPN, all of it.

A leaked secret is not just a string in a file. In a real organization it resolves to a person, and that person has an account in Active Directory, in Entra ID, usually both. Detection that stops at the string leaves the identity switched on.

## The third line: identity response

So the response now has a third step, and it runs in parallel with rotation, not after it.

First, resolve the owner. A finding carries more than the secret: the repository path, the commit that introduced it, the author, the credential type. From that you can resolve the directory identity, the AD account and the Entra ID user, with a mapping you maintain the same way you maintain any ownership data.

Second, disable the account. In Entra ID that is a Microsoft Graph call: set accountEnabled to false and revoke the sign-in sessions, so existing tokens die with the account. In Active Directory the enterprise channel is Group Policy. A GPO distributes the response policy to the management tier: the disabled identity lands on a central response list, and the policy-enforced task runs the disable against AD, stamps the account with the incident reference, and logs it. For hybrid identities the on-prem disable also flows to Entra ID through sync, and cloud-only accounts are disabled through Graph directly. Two doors, same outcome: the identity stops working within minutes, not at the end of a change window.

Third, keep the loud notification. The ticket and the page still happen. Now they carry the identity action as well: account disabled, at this time, under this incident, with this expiry.

## When the secret belongs to a machine

Not every leaked credential resolves to a person. Half the findings in a real sweep are machine credentials: an AWS access key, a Kubernetes service account token, a provider API key, a database password. There is no account to disable, so the response forks at classification, and the machine branch has its own four moves.

Revoke at the issuer first. Deactivate the access key in IAM, revoke the token at the provider, delete the legacy service account token in the cluster. Revocation stops the credential working everywhere at once, including the places you have not found yet. It is the machine equivalent of switching the account off.

Then quarantine the workload. Revoking breaks the application that was legitimately using the credential, so the workload gets the same treatment as the disabled user: scaled down or isolated with a NetworkPolicy until it is redeployed with the replacement secret. And mind the mount trap. A secret mounted as a volume updates in place; a secret injected as an environment variable does not. The pod keeps serving the leaked value until it restarts. Teams "rotate" secrets every week and leave the old one running because nobody forced the rollout.

Then audit the exposure window: CloudTrail for the cloud key, the provider's usage log for the API key, the Kubernetes audit log for what that service account actually did. Production-critical workloads sit behind the same approval gate as tier-0 accounts, because auto-quarantining the wrong deployment is its own incident.

The prevention is parallel too. Workload identity federation and short-lived projected tokens make the credential in the repo worthless by the time anyone finds it, and an external secrets operator syncing from a vault means the replacement propagates from one place. A leaked short-lived token is a non-event. A leaked static key is an incident. The fork still matters; prevention just shrinks the machine branch over time.

## The safeguards are the design

Auto-disabling accounts is a loaded weapon, and the safeguards are not decoration. They are the difference between a control and an incident generator.

Break-glass and tier-0 accounts are never auto-disabled. Neither are protected service accounts. For those, the automation stops at a pending approval state and pages a human at critical severity. An approval gate for privileged identities is not a weakness in the automation. It is the automation knowing where its authority ends.

Every disable is time-boxed. It carries an expiry and a re-enable path that is one action, tested, and audited. A false positive should cost someone a support call, not their afternoon.

And restoration is earned, not automatic. The disable also creates a task in Workday assigning the user the security training on safe secrets handling. The account stays disabled past its expiry until that training task is complete. Expiry says the account may come back; the completed training says the person is ready for it to come back. A security approver can override the gate, and the override is written into the audit trail like everything else. This turns the worst day of someone's quarter into the moment the training actually lands, instead of a slide deck they click through in March.

Dry run first. The response ships in observe-only mode, where it resolves owners and records what it would have done. You run it that way until the owner mapping proves itself against real findings. Then you enforce for standard users. Privileged accounts stay behind the approval gate even after that.

And the uncomfortable one: an attacker who can plant a secret in a repository could try to get a victim's account disabled. That is a denial-of-service shape, and you design for it directly. Protected accounts, approval gates, fast re-enable, and an audit trail that shows exactly which finding caused which disable. The audit trail is JSON-lines boring on purpose: finding ID, resolved identity, action taken or gated, timestamps. Never the secret itself. A response system that logs the credential becomes the second leak.

## How an organization rolls this out

Phase one is observe-only, measured on owner-resolution accuracy. If the mapping is wrong, nothing else matters. Phase two enforces for standard user accounts, with the re-enable path staffed and timed. Phase three brings privileged accounts into the flow behind dual approval. At each phase the metric that counts is the same: minutes from finding to identity disabled, and false-disable rate. The first number should fall off a cliff compared to rotation-only response. The second should stay at zero for protected accounts by construction, and near zero everywhere else before you widen the scope.

## The rule I kept

A secret is an identity problem wearing a string's clothes. Detection tells you the string exists. Rotation eventually replaces it. But the window between the two is where the damage happens, and the only control that closes that window at machine speed is switching the identity off. Guardrail first, history sweep second, and now identity response third, with the safeguards doing as much work as the disable itself.

The reference implementation, including the GPO deployment design and the PowerShell response script, is here: https://github.com/seshikanthguduri/secrets-defense-in-depth
