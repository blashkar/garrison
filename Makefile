VM   ?= agentlab
REPO := $(CURDIR)
OUT  := $(CURDIR)/.lab-out

# The mounts need this checkout's absolute path, so they're set here rather than
# in lab/agentlab.yaml: the repo read-only, .lab-out writable at /mnt/lab-out.
MOUNTS := [{"location":"$(REPO)","writable":false},{"location":"$(OUT)","mountPoint":"/mnt/lab-out","writable":true}]

.PHONY: lab-up lab-check lab-shell lab-stop lab-destroy hooks secrets-scan

lab-up: ## Create (first time) and start the VM
	@mkdir -p $(OUT)
	@limactl list -q | grep -qx $(VM) || \
		limactl create --tty=false --name=$(VM) --set '.mounts = $(MOUNTS)' lab/agentlab.yaml
	limactl start --tty=false $(VM)

lab-check: ## Verify the VM's isolation
	@VM=$(VM) REPO=$(REPO) lab/check.sh

lab-shell: ## Open a shell in the VM, in the repo
	limactl shell --workdir $(REPO) $(VM)

lab-stop:
	limactl stop $(VM)

lab-destroy: ## Delete the VM and everything in it (.lab-out on the Mac is kept)
	limactl delete --force $(VM)

hooks: ## Enable the repo's git hooks (gitleaks on every commit)
	git config core.hooksPath .githooks

secrets-scan: ## Scan the whole git history for secrets
	gitleaks git --redact --no-banner --verbose .
