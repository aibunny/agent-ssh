# Pre-merge review

## Code review against the specs

Reviewer: a separate Opus 5.6 agent that did not write the code. It read the diff, ran the suite, and changed copies of the code to see which tests noticed.

It found 15 problems. All are fixed. The ones that broke a stated rule:

- A single-use approval still worked if its file could not be deleted.
- `sudo -u <user> bash *` passed the check for open-ended rules.
- `session list` failed while another caller cleaned up a session.
- Simultaneous identical requests were recorded more than once.
- Opening a session on a protected server had no test that would notice a missing approval check.

Testing the fixes exposed one more: on macOS, simultaneous deletes of one file can all succeed, so racing callers could share a single-use approval. Approvals are now claimed by renaming the file.

## Security review

Not done. The model's safety filter stopped the reviewer that was asked to attack the command rules, approvals, and isolation. A person or another approved reviewer should do this before 0.3.0 is released.
