VM   ?= agentlab
REPO := $(CURDIR)
OUT  := $(CURDIR)/.lab-out

# The mounts need this checkout's absolute path, so they're set here rather than
# in lab/agentlab.yaml: the repo read-only, .lab-out writable at /mnt/lab-out.
MOUNTS := [{"location":"$(REPO)","writable":false},{"location":"$(OUT)","mountPoint":"/mnt/lab-out","writable":true}]

.PHONY: lab-up lab-check lab-shell lab-stop lab-destroy hooks secrets-scan app-build app-up app-down app-logs eval test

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

# --- The test app, run inside the VM --------------------------------------------
IN_VM := limactl shell --workdir $(REPO) $(VM)
EVAL_ARGS ?=

app-build: ## Build the lab image (simulated tools, agents, evals)
	$(IN_VM) docker build -q -t garrison-lab:dev .

app-up: app-build ## Start the simulated tools and the three agents
	$(IN_VM) docker compose up -d --wait

app-down:
	$(IN_VM) docker compose --profile eval down

app-logs:
	$(IN_VM) docker compose logs --tail=100

eval: ## Run the eval scenarios: make eval EVAL_ARGS="--runs 3"
	$(IN_VM) docker compose run --rm evals python -m garrison_lab.evals.run $(EVAL_ARGS)

test: app-build ## Run the unit tests in a read-only container
	$(IN_VM) docker run --rm --read-only --cap-drop ALL -v $(REPO)/src:/app/src:ro -v $(REPO)/evals:/app/evals:ro \
		-v $(REPO)/tests:/app/tests:ro garrison-lab:dev python -m unittest discover -s /app/tests
