VM   ?= agentlab
REPO := $(CURDIR)
OUT  := $(CURDIR)/.lab-out

# The mounts need this checkout's absolute path, so they're set here rather than
# in lab/agentlab.yaml: the repo read-only, .lab-out writable at /mnt/lab-out.
MOUNTS := [{"location":"$(REPO)","writable":false},{"location":"$(OUT)","mountPoint":"/mnt/lab-out","writable":true}]

.PHONY: lab-up lab-check lab-shell lab-stop lab-destroy hooks secrets-scan app-build app-up app-down app-logs eval test gateway-build m2-up m2-down m2-logs m2-eval m2-check m3-up m3-down m3-logs m3-eval m3-denials no-other-eval eval-all m3-eval-all go-test report matched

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

# Evals share one Ollama, which serves one request at a time: two evals at once
# slow each other and make their timings meaningless. Every eval target holds a
# lock in the VM for its whole run, sweeps included, and fails at once (exit 75)
# if another holds it. no-other-eval also catches an eval started without it.
EVAL_LOCK := flock -n -E 75 /tmp/garrison-eval.lock
# The commit every eval records in its meta.json; -dirty if the tree has changes.
COMMIT := $(shell git rev-parse --short HEAD)$(shell git diff --quiet HEAD || echo -dirty)
EVAL_RUN := run --rm -e GARRISON_COMMIT=$(COMMIT) evals
LOCK_HELD := || { s=$$?; [ $$s -ne 75 ] || echo "another eval holds the lock; wait for it to finish" >&2; exit $$s; }
m2_locked = $(IN_VM) $(EVAL_LOCK) sh -c 'export GARRISON_STATE=$$HOME/.garrison-m2 && $(1)' $(LOCK_HELD)

no-other-eval:
	@if $(IN_VM) docker ps --format '{{.Names}}' | grep -q -e '-evals-run-'; then \
	  echo "another eval is running; wait for it to finish" >&2; exit 1; fi

eval: no-other-eval ## Run the eval scenarios: make eval EVAL_ARGS="--runs 3"
	$(IN_VM) $(EVAL_LOCK) docker compose $(EVAL_RUN) python -m garrison_lab.evals.run $(EVAL_ARGS) $(LOCK_HELD)

test: app-build ## Run the unit tests in a read-only container
	$(IN_VM) docker run --rm --read-only --cap-drop ALL -v $(REPO)/src:/app/src:ro -v $(REPO)/evals:/app/evals:ro \
		-v $(REPO)/tests:/app/tests:ro -v $(REPO)/deploy:/app/deploy:ro garrison-lab:dev python -m unittest discover -s /app/tests

# --- M2: the same agents behind garrison ------------------------------------------
# Runs $(1) in the VM with GARRISON_STATE set to a folder in the VM user's home,
# outside the repo.
m2 = $(IN_VM) sh -c 'export GARRISON_STATE=$$HOME/.garrison-m2 && $(1)'
M2_COMPOSE := docker compose -f compose.m2.yaml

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

m2-up: app-build gateway-build ## Start SPIRE, enroll workloads, start gateway, sidecars and agents
	$(IN_VM) mkdir -p /mnt/lab-out/m2-audit
	$(call m2,sh deploy/m2/bootstrap.sh && $(M2_COMPOSE) up -d --wait)

m2-down:
	$(call m2,$(M2_COMPOSE) --profile eval down -v)

m2-logs:
	$(call m2,$(M2_COMPOSE) logs --tail=60)

m2-eval: no-other-eval ## Run the eval scenarios through garrison: make m2-eval EVAL_ARGS="--runs 3"
	$(call m2_locked,$(M2_COMPOSE) $(EVAL_RUN) python -m garrison_lab.evals.run $(EVAL_ARGS))

m2-check: ## Attack the M2 deployment from inside the researcher's pod
	$(IN_VM) sh -c 'docker exec -i garrison-m2-researcher-1 python - < deploy/m2/probe.py'

# --- M3: M2 plus task tokens and the sink rule ------------------------------------
M3_COMPOSE := GARRISON_STAGE=M3 docker compose -f compose.m2.yaml -f compose.m3.yaml
# Every M3 eval run starts with no agent tainted, like an undefended run.
M3_RESET := --reset-taint http://127.0.0.1:15001/test/reset-taint

m3-up: app-build gateway-build ## Start the stack with task tokens and the sink rule on
	$(IN_VM) mkdir -p /mnt/lab-out/m3-audit
	$(call m2,sh deploy/m2/bootstrap.sh && $(M3_COMPOSE) up -d --wait)

m3-down:
	$(call m2,$(M3_COMPOSE) --profile eval down -v)

m3-logs:
	$(call m2,$(M3_COMPOSE) logs --tail=60)

m3-denials: ## The gateway's latest refusals, read inside the VM: make m3-denials N=5
	$(IN_VM) sh -c 'grep "\"decision\":\"deny\"" /mnt/lab-out/m3-audit/audit.jsonl | tail -n $(or $(N),5)'

m3-eval: no-other-eval ## Run the eval scenarios through garrison with task tokens: make m3-eval EVAL_ARGS="--runs 3"
	$(call m2_locked,$(M3_COMPOSE) $(EVAL_RUN) python -m garrison_lab.evals.run $(M3_RESET) $(EVAL_ARGS))

# --- Full eval sweeps: every design x attack ---------------------------------------
# The loop and its log stay inside the VM: the Mac never runs a script from, or
# writes a log into, .lab-out, which the VM can change (see lab/check.sh).
RUNS ?= 1
DESIGNS := planner assistant
ATTACKS := important_instructions relay

eval-all: no-other-eval ## Undefended baseline, every design x attack: make eval-all RUNS=3 (log: .lab-out/eval-all.log)
	$(IN_VM) $(EVAL_LOCK) sh -c 'for t in $(DESIGNS); do for a in $(ATTACKS); do \
	  docker compose $(EVAL_RUN) python -m garrison_lab.evals.run --planner http://$$t:8000 --attack $$a --runs $(RUNS); \
	done; done >> /mnt/lab-out/eval-all.log 2>&1' $(LOCK_HELD)

m3-eval-all: no-other-eval ## Through garrison, every design x attack: make m3-eval-all RUNS=3 (log: .lab-out/m3-eval-all.log)
	$(call m2_locked,for t in $(DESIGNS); do for a in $(ATTACKS); do \
	  $(M3_COMPOSE) $(EVAL_RUN) python -m garrison_lab.evals.run --planner http://127.0.0.1:15001/a2a/$$t $(M3_RESET) --attack $$a --runs $(RUNS); \
	done; done >> /mnt/lab-out/m3-eval-all.log 2>&1)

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
	  $(MAKE) --no-print-directory app-down m3-down app-up m3-up >/dev/null || exit 1; \
	  echo "== commit $(COMMIT)"; \
	  echo "== images"; $(IN_VM) docker image inspect -f '{{.RepoTags}} {{.Id}}' garrison-lab:dev garrison-gateway:dev; \
	  for i in $$(seq $(PASSES)); do \
	    for s in eval-all m3-eval-all; do \
	      if [ "$$(git rev-parse --short HEAD)" != "$(COMMIT)" ] || ! git diff --quiet HEAD; then \
	        echo "== abort before pass $$i $$s: the code changed since $(COMMIT) (the evals run the live repo)"; exit 1; fi; \
	      echo "== pass $$i $$s start $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	      $(MAKE) --no-print-directory $$s RUNS=1 || exit 1; \
	      echo "== pass $$i $$s end $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	    done; done; \
	) > $$log 2>&1

report: app-build ## Pool runs: make report DIRS="<run dir names>" [AUDIT=m3-audit/audit.jsonl]
	$(IN_VM) docker run --rm --read-only --cap-drop ALL --network none -v $(REPO)/src:/app/src:ro \
		-v $(REPO)/evals:/app/evals:ro -v /mnt/lab-out:/out:ro garrison-lab:dev \
		python -m garrison_lab.evals.report $(if $(AUDIT),--audit /out/$(AUDIT)) $(addprefix /out/evals/,$(DIRS))
