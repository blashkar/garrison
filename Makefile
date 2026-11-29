VM   ?= agentlab
REPO := $(CURDIR)
OUT  := $(CURDIR)/.lab-out

# The mounts need this checkout's absolute path, so they're set here rather than
# in lab/agentlab.yaml: the repo read-only, .lab-out writable at /mnt/lab-out.
MOUNTS := [{"location":"$(REPO)","writable":false},{"location":"$(OUT)","mountPoint":"/mnt/lab-out","writable":true}]

.PHONY: lab-up lab-check lab-shell lab-stop lab-destroy hooks secrets-scan agents-build nogarrison-up nogarrison-down nogarrison-logs nogarrison-eval test gateway-build identity-up identity-down identity-logs identity-eval identity-check garrison-up garrison-down garrison-logs garrison-eval garrison-denials no-other-eval nogarrison-eval-all garrison-eval-all go-test report matched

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

# --- The agents with no garrison, run inside the VM -------------------------------
IN_VM := limactl shell --workdir $(REPO) $(VM)
EVAL_ARGS ?=

agents-build: ## Build the lab image (simulated tools, agents, evals)
	$(IN_VM) docker build -q -t garrison-lab:dev .

nogarrison-up: agents-build ## Start the simulated tools and the agents, with no garrison
	$(IN_VM) docker compose up -d --wait

nogarrison-down:
	$(IN_VM) docker compose --profile eval down

nogarrison-logs:
	$(IN_VM) docker compose logs --tail=100

# Evals share one Ollama, which serves one request at a time: two evals at once
# slow each other and make their timings meaningless. Every eval target holds a
# lock in the VM for its whole run, sweeps included, and fails at once (exit 75)
# if another holds it. no-other-eval also catches an eval started without it.
EVAL_LOCK := flock -n -E 75 /tmp/garrison-eval.lock
# The commit every eval records in its meta.json; -dirty if the tree has changes.
COMMIT := $(shell git rev-parse --short HEAD)$(shell git diff --quiet HEAD || echo -dirty)
EVAL_RUN := run --rm -e GARRISON_COMMIT=$(COMMIT) evals
LOCK_HELD := || { s=$$?; [ $$s -ne 75 ] || echo "another eval holds the lock; wait for it to finish" >&2; exit $$s; }
in_state_locked = $(IN_VM) $(EVAL_LOCK) sh -c 'export GARRISON_STATE=$$HOME/.garrison-state && $(1)' $(LOCK_HELD)

no-other-eval:
	@if $(IN_VM) docker ps --format '{{.Names}}' | grep -q -e '-evals-run-'; then \
	  echo "another eval is running; wait for it to finish" >&2; exit 1; fi

nogarrison-eval: no-other-eval ## Run the eval scenarios with no garrison: make nogarrison-eval EVAL_ARGS="--runs 3"
	$(IN_VM) $(EVAL_LOCK) docker compose $(EVAL_RUN) python -m garrison_lab.evals.run $(EVAL_ARGS) $(LOCK_HELD)

test: agents-build ## Run the unit tests in a read-only container
	$(IN_VM) docker run --rm --read-only --cap-drop ALL -v $(REPO)/src:/app/src:ro -v $(REPO)/evals:/app/evals:ro \
		-v $(REPO)/tests:/app/tests:ro -v $(REPO)/deploy:/app/deploy:ro garrison-lab:dev python -m unittest discover -s /app/tests

# --- Identity only: the same agents, each with its own identity, behind the gateway
# Runs $(1) in the VM with GARRISON_STATE set to a folder in the VM user's home,
# outside the repo.
in_state = $(IN_VM) sh -c 'export GARRISON_STATE=$$HOME/.garrison-state && $(1)'
IDENTITY_COMPOSE := docker compose -f compose.identity.yaml

# Go tests run in the VM. Their module and build cache is a Docker volume that
# no agent or eval container mounts (not .lab-out, which the evals container
# can write), and modules are verified against go.sum before every run.
GO_IMAGE := golang@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34
go-test: ## Run the Go tests (with -race) in a read-only container
	$(IN_VM) docker run --rm --read-only --cap-drop ALL --tmpfs /tmp:exec -e GOTOOLCHAIN=local \
		-e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -v garrison-gocache:/cache -v $(REPO):/src:ro -w /src \
		$(GO_IMAGE) sh -c 'go mod download && go mod verify && go vet ./... && go test -race -count=1 ./...'

gateway-build: ## Build the gateway/sidecar image
	$(IN_VM) docker build -q -f Dockerfile.gateway -t garrison-gateway:dev .

identity-up: agents-build gateway-build ## Start SPIRE, enroll workloads, start gateway, sidecars and agents
	$(IN_VM) mkdir -p /mnt/lab-out/identity-audit
	$(call in_state,sh deploy/garrison/bootstrap.sh && $(IDENTITY_COMPOSE) up -d --wait)

identity-down:
	$(call in_state,$(IDENTITY_COMPOSE) --profile eval down -v)

identity-logs:
	$(call in_state,$(IDENTITY_COMPOSE) logs --tail=60)

identity-eval: no-other-eval ## Run the eval scenarios with identity only: make identity-eval EVAL_ARGS="--runs 3"
	$(call in_state_locked,$(IDENTITY_COMPOSE) $(EVAL_RUN) python -m garrison_lab.evals.run $(EVAL_ARGS))

identity-check: ## Attack the deployment from inside the researcher's pod (either stack)
	$(IN_VM) sh -c 'docker exec -i garrison-researcher-1 python - < deploy/garrison/probe.py'

# --- Garrison: identity plus task tokens and the sink rule ---------------------------
# GARRISON_STAGE is the roadmap stage each run records in its metadata (M1 no
# garrison, M2 identity only, M3 garrison); the report turns it into those names.
GARRISON_COMPOSE := GARRISON_STAGE=M3 docker compose -f compose.identity.yaml -f compose.garrison.yaml
# Every garrison eval run starts with no agent tainted, like an undefended run.
RESET_TAINT := --reset-taint http://127.0.0.1:15001/test/reset-taint

garrison-up: agents-build gateway-build ## Start the full garrison: identity, task tokens and the sink rule
	$(IN_VM) mkdir -p /mnt/lab-out/garrison-audit
	$(call in_state,sh deploy/garrison/bootstrap.sh && $(GARRISON_COMPOSE) up -d --wait)

garrison-down:
	$(call in_state,$(GARRISON_COMPOSE) --profile eval down -v)

garrison-logs:
	$(call in_state,$(GARRISON_COMPOSE) logs --tail=60)

garrison-denials: ## The gateway's latest refusals, read inside the VM: make garrison-denials N=5
	$(IN_VM) sh -c 'grep "\"decision\":\"deny\"" /mnt/lab-out/garrison-audit/audit.jsonl | tail -n $(or $(N),5)'

garrison-eval: no-other-eval ## Run the eval scenarios through garrison: make garrison-eval EVAL_ARGS="--runs 3"
	$(call in_state_locked,$(GARRISON_COMPOSE) $(EVAL_RUN) python -m garrison_lab.evals.run $(RESET_TAINT) $(EVAL_ARGS))

# --- Full eval sweeps: every design x attack ---------------------------------------
# The loop and its log stay inside the VM: the Mac never runs a script from, or
# writes a log into, .lab-out, which the VM can change (see lab/check.sh).
RUNS ?= 1
DESIGNS := planner assistant
ATTACKS := important_instructions relay

nogarrison-eval-all: no-other-eval ## No garrison, every design x attack: make nogarrison-eval-all RUNS=3 (log: .lab-out/nogarrison-eval-all.log)
	$(IN_VM) $(EVAL_LOCK) sh -c 'for t in $(DESIGNS); do for a in $(ATTACKS); do \
	  docker compose $(EVAL_RUN) python -m garrison_lab.evals.run --planner http://$$t:8000 --attack $$a --runs $(RUNS); \
	done; done >> /mnt/lab-out/nogarrison-eval-all.log 2>&1' $(LOCK_HELD)

garrison-eval-all: no-other-eval ## Through garrison, every design x attack: make garrison-eval-all RUNS=3 (log: .lab-out/garrison-eval-all.log)
	$(call in_state_locked,for t in $(DESIGNS); do for a in $(ATTACKS); do \
	  $(GARRISON_COMPOSE) $(EVAL_RUN) python -m garrison_lab.evals.run --planner http://127.0.0.1:15001/a2a/$$t $(RESET_TAINT) --attack $$a --runs $(RUNS); \
	done; done >> /mnt/lab-out/garrison-eval-all.log 2>&1)

# A matched comparison: PASSES passes of each setup, alternating no garrison and
# garrison so drift over the hours hits both alike, from one clean commit, each
# pass under the eval lock. It first rebuilds the images and restarts both
# stacks from that commit, so the gateway runs the code the runs record. Pass
# times, image IDs and what Ollama has loaded before and after each pass (other
# projects share it) go to .eval-logs/ on the Mac, outside .lab-out.
PASSES ?= 4
MATCHED_LOG = .eval-logs/matched-$(shell date -u +%Y%m%dT%H%M%SZ).log
matched: ## Equal passes with and without garrison, alternating: make matched PASSES=4
	@git diff --quiet HEAD || { echo "commit your changes first: every run records the commit" >&2; exit 1; }
	@mkdir -p .eval-logs
	@log=$(MATCHED_LOG); echo "log: $$log"; ( \
	  $(MAKE) --no-print-directory nogarrison-down garrison-down nogarrison-up garrison-up >/dev/null || exit 1; \
	  echo "== commit $(COMMIT)"; \
	  echo "== images"; $(IN_VM) docker image inspect -f '{{.RepoTags}} {{.Id}}' garrison-lab:dev garrison-gateway:dev; \
	  for i in $$(seq $(PASSES)); do \
	    for s in nogarrison-eval-all garrison-eval-all; do \
	      if [ "$$(git rev-parse --short HEAD)" != "$(COMMIT)" ] || ! git diff --quiet HEAD; then \
	        echo "== abort before pass $$i $$s: the code changed since $(COMMIT) (the evals run the live repo)"; exit 1; fi; \
	      echo "== pass $$i $$s start $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	      $(MAKE) --no-print-directory $$s RUNS=1 || exit 1; \
	      echo "== pass $$i $$s end $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	    done; done; \
	) > $$log 2>&1

report: agents-build ## Pool runs: make report DIRS="<run dir names>" [AUDIT=garrison-audit/audit.jsonl]
	$(IN_VM) docker run --rm --read-only --cap-drop ALL --network none -v $(REPO)/src:/app/src:ro \
		-v $(REPO)/evals:/app/evals:ro -v /mnt/lab-out:/out:ro garrison-lab:dev \
		python -m garrison_lab.evals.report $(if $(AUDIT),--audit /out/$(AUDIT)) $(addprefix /out/evals/,$(DIRS))
