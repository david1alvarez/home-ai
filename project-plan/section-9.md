# Phase 9 — Operator workflow consolidation

**Goal:** Repository documentation and entry points sufficient for a future operator to use without the chat history.

## 16.1 README.md

Top-level repository entry point. Contains:
- Purpose and threat model (see [purpose-and-threat-model.md](purpose-and-threat-model.md)).
- Conventions (see [conventions.md](conventions.md)), including the per-host structure and VLAN scheme.
- Architecture overview (see [architecture.md](architecture.md)).
- Per-phase summary linking to runbooks.
- Build instructions: how to build Guardian, apply Terraform per host, apply Ansible.
- Disaster recovery summary linking to full runbook.
- Out-of-scope statement (see [out-of-scope.md](out-of-scope.md)).

## 16.2 justfile

```just
build-guardian:
    cd guardian && cargo build --release

test-guardian:
    cd guardian && cargo test
    cd guardian && cargo clippy -- -D warnings

terraform-apply-sandbox:
    cd terraform/sandbox && terraform apply

terraform-apply-ai:
    cd terraform/ai && terraform apply

terraform-apply: terraform-apply-ai terraform-apply-sandbox

# Apply Ansible to one or both hosts. Default: all.
# Apply order matters: AI host first (so Caddy generates the cert), then sandbox
# (so Guardian pins it).
ansible-apply tag="all":
    ansible-playbook -i ansible/inventory.yml ansible/site.yml --tags {{tag}}

ansible-apply-ai tag="all":
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/ai-host.yml --tags {{tag}}
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/ollama.yml --tags {{tag}}
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/caddy.yml --tags {{tag}}

ansible-apply-sandbox tag="all":
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/sandbox-host.yml --tags {{tag}}
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/guardian.yml --tags {{tag}}
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/openclaw.yml --tags {{tag}}
    ansible-playbook -i ansible/inventory.yml ansible/playbooks/ntfy.yml --tags {{tag}}

deploy-guardian: build-guardian
    just ansible-apply-sandbox tag=guardian

snapshot-all:
    ssh root@pve-sandbox 'for id in 200 201 203; do pct snapshot $id pre-deploy-$(date +%Y%m%d-%H%M); done'
    ssh root@pve-ai 'for id in 302 304; do pct snapshot $id pre-deploy-$(date +%Y%m%d-%H%M); done'

audit-recent:
    ssh root@pve-sandbox 'pct exec 200 -- sqlite3 /var/lib/guardian/guardian.db \
      "SELECT seq, ts, event_type, model FROM audit_log ORDER BY seq DESC LIMIT 30;"'

caddy-access-recent:
    ssh root@pve-ai 'pct exec 304 -- tail -n 30 /var/log/caddy/access.log | jq .'

ntfy-test:
    ssh root@pve-sandbox 'pct exec 200 -- curl -u guardian:$NTFY_PASS \
      -d "test from operator" http://10.0.1.20/claw-approval'

guardian-logs:
    ssh root@pve-sandbox 'pct exec 200 -- journalctl -u guardian -f'

caddy-logs:
    ssh root@pve-ai 'pct exec 304 -- journalctl -u caddy -f'

ollama-logs:
    ssh root@pve-ai 'pct exec 302 -- journalctl -u ollama -f'

rotate-caddy-bearer:
    @echo "See docs/runbooks/07-rotate-caddy-bearer.md — this is interactive"
```

## 16.3 ansible/site.yml

Top-level orchestration, in dependency order:

```yaml
# AI host first: bridges, ROCm, Ollama, Caddy (which generates the leaf cert
# and stages it for Guardian to pin).
- import_playbook: playbooks/ai-host.yml
- import_playbook: playbooks/ollama.yml
- import_playbook: playbooks/caddy.yml

# Sandbox host second: bridges, Tailscale, Guardian (pins Caddy's cert),
# ntfy, OpenClaw (depends on Guardian's LLM endpoint).
- import_playbook: playbooks/sandbox-host.yml
- import_playbook: playbooks/guardian.yml
- import_playbook: playbooks/ntfy.yml
- import_playbook: playbooks/openclaw.yml
```

The cross-host dependency (Caddy cert → Guardian pin) is implemented via the Ansible `delegate_to: localhost` + slurp/copy pattern in `section-3b.md` §8b.2 step 4. First apply works in one pass because the sandbox-side roles read the cert from the local checkout, not from the AI host directly.

## 16.4 ansible/inventory.yml

```yaml
all:
  children:
    sandbox:
      hosts:
        pve-sandbox:
          ansible_host: 10.10.10.1
          ansible_user: root
    ai:
      hosts:
        pve-ai:
          ansible_host: 10.10.40.1
          ansible_user: root
```

## 16.5 Verifications

- `just test-guardian` passes from clean checkout.
- `just terraform-apply` (which runs both roots) from clean checkout brings up all five LXCs across two hosts.
- `just ansible-apply` configures all to working state — running site.yml in the documented order is sufficient.
- `just deploy-guardian` rolls out a new Guardian binary without touching the AI host.
- README is sufficient for another senior engineer to get to a working build without questions.
