# MergeNotary GitHub Action (`theperipetycompany/merge-notary-action`)

Zero-dependency Node 24 GitHub Action for catching **AI-PR Segregation-of-Duties (SoD)** self-approval loopholes (`claude-code-action[bot]`, `codex-action[bot]`, Copilot, Devin, Cursor) and notarizing tamper-evident **Ed25519 + RFC-3161** receipts.

## Usage

```yaml
name: MergeNotary AI-PR SoD Gate
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  pull_request_review:
    types: [submitted, dismissed]

permissions:
  contents: read
  pull-requests: read
  actions: read

jobs:
  mergenotary:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: theperipetycompany/merge-notary-action@v1
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fail-on-violation: 'true'
          # Optional external transparency log:
          # notary-url: https://mergenotary.dev
          # api-key: ${{ secrets.MERGENOTARY_API_KEY }}
```

Source monorepo: [`theperipetycompany/merge-notary`](https://github.com/theperipetycompany/merge-notary) · Security: [`https://mergenotary.dev/security`](https://mergenotary.dev/security)
