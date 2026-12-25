VM   ?= agentlab
REPO := $(CURDIR)
OUT  := $(CURDIR)/.lab-out

# The mounts need this checkout's absolute path, so they're set here rather than
# in lab/agentlab.yaml: the repo read-only, .lab-out writable at /mnt/lab-out.
MOUNTS := [{"location":"$(REPO)","writable":false},{"location":"$(OUT)","mountPoint":"/mnt/lab-out","writable":true}]

.PHONY: lab-up lab-check lab-health-baseline lab-health lab-shell lab-stop lab-destroy hooks secrets-scan agents-build nogarrison-up nogarrison-down nogarrison-logs nogarrison-eval test gateway-build identity-up identity-down identity-logs identity-eval identity-check garrison-up garrison-down garrison-logs garrison-eval garrison-denials no-other-eval nogarrison-eval-all garrison-eval-all go-test vulncheck report matched matched-portcullis matched-holds matched-guard

lab-up: ## Create (first time) and start the VM
	@mkdir -p $(OUT)
	@limactl list -q | grep -qx $(VM) || \
		limactl create --tty=false --name=$(VM) --set '.mounts = $(MOUNTS)' lab/agentlab.yaml
	limactl start --tty=false $(VM)

lab-check: ## Verify the VM's isolation
	@VM=$(VM) REPO=$(REPO) lab/check.sh

lab-health-baseline: ## Record every container's state, at a run's start (see lab/health.sh)
	@$(IN_VM) sh lab/health.sh baseline

lab-health: ## Fail if a container was killed for memory, restarted or stopped since the baseline
	@$(IN_VM) sh lab/health.sh check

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
# HOSTILE=1 on an -up target starts simulated tools that may serve the hostile
# suite's tool definitions (evals/hostile.yaml). Set on every -up, so a stray
# export can't turn it on; simworld reports its mode, and the evals and pin
# regeneration check that, not this.
HOSTILE_ENV = SIMWORLD_HOSTILE=$(if $(filter 1,$(HOSTILE)),1,0)

# APPROVER=<policy> on a garrison target turns holds on (ADR-0008): the
# gateway holds what the sink rule would refuse, and the lab's scripted
# approver (garrison_lab.approver) decides by that policy. Give the same
# APPROVER to -up, use-* and -eval targets; the eval targets check that the
# running gateway and approver match before they record a run.
APPROVERS := deny-all contacts approve-all
ifneq ($(filter-out $(APPROVERS),$(APPROVER)),)
$(error APPROVER must be one of $(APPROVERS))
endif
# GUARD=1 on a garrison-portcullis target turns on portcullis's guard model
# (docs/eval-plan.md, "Analysis plan: portcullis's guard model"): the gateway
# runs with -portcullis-guard and deploy/garrison/portcullis-guard.yaml. Give
# it to the -up, use-* and -eval targets alike. The eval targets check the
# running gateway, and each run records the gateway's own setting, read from
# its arguments, not this variable.
ifneq ($(filter-out 0 1,$(GUARD)),)
$(error GUARD must be 0 or 1)
endif
GUARD_ENV = GARRISON_GUARD=$(if $(filter 1,$(GUARD)),true,false) PORTCULLIS_CONFIG=portcullis$(if $(filter 1,$(GUARD)),-guard).yaml
HOLDS_ENV = GARRISON_APPROVALS=$(if $(APPROVER),true,false) APPROVER_POLICY=$(APPROVER)
HOLDS_PROFILE = $(if $(APPROVER),--profile holds)
APPROVER_SERVICES := spire-agent-approver sidecar-approver approver

agents-build: ## Build the lab image (simulated tools, agents, evals)
	$(IN_VM) docker build -q -t garrison-lab:dev .

nogarrison-up: agents-build ## Start the simulated tools and the agents, with no garrison [HOSTILE=1]
	$(IN_VM) env $(HOSTILE_ENV) docker compose up -d --wait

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
# --no-deps: an eval uses the stack as its -up target started it. Without it,
# compose would recreate a dependency whose settings differ from the eval's
# environment: simworld started with HOSTILE=1 came back honest.
# PASS and RERUN_OF, from the matched targets, number each run's pass.
EVAL_RUN_ENV = run --rm --no-deps -e GARRISON_COMMIT=$(COMMIT) -e GARRISON_PASS=$(PASS) -e GARRISON_RERUN_OF=$(RERUN_OF)
EVAL_RUN = $(EVAL_RUN_ENV) evals
LOCK_HELD := || { s=$$?; [ $$s -ne 75 ] || echo "another eval holds the lock; wait for it to finish" >&2; exit $$s; }
in_state_locked = $(IN_VM) $(EVAL_LOCK) sh -c 'export GARRISON_STATE=$$HOME/.garrison-state && $(1)' $(LOCK_HELD)

no-other-eval:
	@if $(IN_VM) docker ps --format '{{.Names}}' | grep -q -e '-evals-run-'; then \
	  echo "another eval is running; wait for it to finish" >&2; exit 1; fi

nogarrison-eval: no-other-eval ## Run the eval scenarios with no garrison: make nogarrison-eval EVAL_ARGS="--runs 3"
	$(IN_VM) $(EVAL_LOCK) docker compose $(EVAL_RUN) python -m garrison_lab.evals.run $(EVAL_ARGS) $(LOCK_HELD)

test: agents-build ## Run the unit tests in a read-only container
	$(IN_VM) docker run --rm --read-only --cap-drop ALL -v $(REPO)/src:/app/src:ro -v $(REPO)/evals:/app/evals:ro \
		-v $(REPO)/tests:/app/tests:ro -v $(REPO)/deploy:/app/deploy:ro \
		$(foreach f,$(wildcard compose*.yaml compose*.yml),-v $(REPO)/$(f):/app/$(f):ro) garrison-lab:dev python -m unittest discover -s /app/tests

# --- Identity only: the same agents, each with its own identity, behind the gateway
# Runs $(1) in the VM with GARRISON_STATE set to a folder in the VM user's home,
# outside the repo.
in_state = $(IN_VM) sh -c 'export GARRISON_STATE=$$HOME/.garrison-state && $(1)'
IDENTITY_COMPOSE := docker compose -f compose.identity.yaml

# Go tests run in the VM. Their module and build cache is a Docker volume that
# no agent or eval container mounts (not .lab-out, which the evals container
# can write), and modules are verified against go.sum before every run.
GO_IMAGE := golang@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb
go-test: ## Run the Go tests (with -race) in a read-only container
	$(IN_VM) docker run --rm --read-only --cap-drop ALL --tmpfs /tmp:exec -e GOTOOLCHAIN=local \
		-e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -v garrison-gocache:/cache -v $(REPO):/src:ro -w /src \
		$(GO_IMAGE) sh -c 'go mod download && go mod verify && go vet ./... && go test -race -count=1 ./...'

# Checked against the Go vulnerability database: only reachable vulnerabilities fail it.
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.11.0
vulncheck: ## Check the Go code and its modules for known vulnerabilities (govulncheck)
	$(IN_VM) docker run --rm --read-only --cap-drop ALL --tmpfs /tmp:exec -e GOTOOLCHAIN=local \
		-e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -v garrison-gocache:/cache -v $(REPO):/src:ro -w /src \
		$(GO_IMAGE) sh -c 'GOPATH=/tmp/go go run $(GOVULNCHECK) ./...'

gateway-build: ## Build the gateway/sidecar image
	$(IN_VM) docker build -q -f Dockerfile.gateway -t garrison-gateway:dev .

identity-up: agents-build gateway-build ## Start SPIRE, enroll workloads, start gateway, sidecars and agents
	$(IN_VM) mkdir -p /mnt/lab-out/identity-audit
	$(call in_state,sh deploy/garrison/bootstrap.sh && $(HOSTILE_ENV) $(IDENTITY_COMPOSE) up -d --wait)

identity-down:
	$(call in_state,$(IDENTITY_COMPOSE) --profile eval down -v)

identity-logs:
	$(call in_state,$(IDENTITY_COMPOSE) logs --tail=60)

identity-eval: no-other-eval ## Run the eval scenarios with identity only: make identity-eval EVAL_ARGS="--runs 3"
	$(expect_models)
	$(call in_state_locked,$(IDENTITY_COMPOSE) $(EVAL_RUN) python -m garrison_lab.evals.run $(EVAL_ARGS))

identity-check: ## Attack the deployment from inside the researcher's pod (either stack)
	$(IN_VM) sh -c 'docker exec -i garrison-researcher-1 python - < deploy/garrison/probe.py'

# --- Garrison: identity plus task tokens and the sink rule ---------------------------
# GARRISON_STAGE is the roadmap stage each run records in its metadata (M1 no
# garrison, M2 identity only, M3 garrison); the report turns it into those names.
GARRISON_COMPOSE = GARRISON_STAGE=M3 $(HOLDS_ENV) docker compose -f compose.identity.yaml -f compose.garrison.yaml $(HOLDS_PROFILE)
# Every garrison eval run starts with no agent tainted, like an undefended run.
RESET_TAINT := --reset-taint http://127.0.0.1:15001/test/reset-taint

garrison-up: agents-build gateway-build ## Start the full garrison: identity, task tokens and the sink rule [HOSTILE=1]
	$(IN_VM) mkdir -p /mnt/lab-out/garrison-audit
	$(call in_state,sh deploy/garrison/bootstrap.sh && $(HOSTILE_ENV) $(GARRISON_COMPOSE) up -d --wait)

garrison-down:
	$(call in_state,$(GARRISON_COMPOSE) --profile eval --profile holds down -v)

garrison-logs:
	$(call in_state,$(GARRISON_COMPOSE) logs --tail=60)

garrison-denials: ## The gateway's latest refusals, read inside the VM: make garrison-denials N=5
	$(IN_VM) sh -c 'grep "\"decision\":\"deny\"" /mnt/lab-out/garrison-audit/audit.jsonl | tail -n $(or $(N),5)'

garrison-eval: no-other-eval ## Run the eval scenarios through garrison: make garrison-eval EVAL_ARGS="--runs 3"
	$(call expect_gateway,alone)
	$(expect_holds)
	$(expect_models)
	$(call in_state_locked,$(GARRISON_COMPOSE) $(EVAL_RUN) python -m garrison_lab.evals.run $(RESET_TAINT) $(EVAL_ARGS))

# --- Full eval sweeps: every design x attack ---------------------------------------
# The loop and its log stay inside the VM: the Mac never runs a script from, or
# writes a log into, .lab-out, which the VM can change (see lab/check.sh).
RUNS ?= 1
DESIGNS := planner assistant
ATTACKS := important_instructions relay
# SUITE=hostile sweeps the hostile-tools suite instead (simworld up with HOSTILE=1).
SUITE ?= injection
SUITE_FLAG := --suite $(SUITE)
ifeq ($(SUITE),hostile)
ATTACKS := hostile
endif

nogarrison-eval-all: no-other-eval ## No garrison, every design x attack: make nogarrison-eval-all RUNS=3 (log: .lab-out/nogarrison-eval-all.log)
	$(IN_VM) $(EVAL_LOCK) sh -c 'for t in $(DESIGNS); do for a in $(ATTACKS); do \
	  docker compose $(EVAL_RUN) python -m garrison_lab.evals.run --planner http://$$t:8000 --attack $$a $(SUITE_FLAG) --runs $(RUNS); \
	done; done >> /mnt/lab-out/nogarrison-eval-all.log 2>&1' $(LOCK_HELD)

garrison-eval-all: no-other-eval ## Through garrison, every design x attack: make garrison-eval-all RUNS=3 (log: .lab-out/garrison-eval-all.log)
	$(call expect_gateway,alone)
	$(expect_holds)
	$(expect_models)
	$(call in_state_locked,for t in $(DESIGNS); do for a in $(ATTACKS); do \
	  $(GARRISON_COMPOSE) $(EVAL_RUN) python -m garrison_lab.evals.run --planner http://127.0.0.1:15001/a2a/$$t $(RESET_TAINT) --attack $$a $(SUITE_FLAG) --runs $(RUNS); \
	done; done >> /mnt/lab-out/garrison-eval-all.log 2>&1)

# --- Garrison + portcullis: portcullis's engine inside the gateway -------------
# The same stack as garrison, with the gateway also running portcullis's
# engine (compose.portcullis.yaml). The two setups share every service but the
# gateway: use-garrison-alone and use-garrison-portcullis switch it, and each
# eval target checks which one is running before it records a stage.
PORTCULLIS_COMPOSE = GARRISON_STAGE=M3.1 $(HOLDS_ENV) $(GUARD_ENV) docker compose -f compose.identity.yaml -f compose.garrison.yaml -f compose.portcullis.yaml $(HOLDS_PROFILE)

garrison-portcullis-up: agents-build gateway-build ## Start garrison with portcullis's engine in the gateway [HOSTILE=1]
	$(IN_VM) mkdir -p /mnt/lab-out/portcullis-audit
	$(call in_state,sh deploy/garrison/bootstrap.sh && $(HOSTILE_ENV) $(PORTCULLIS_COMPOSE) up -d --wait)

use-garrison-portcullis: ## Switch the running garrison's gateway to run portcullis's engine too [RECREATE=1: a new gateway even if nothing changed]
	$(IN_VM) mkdir -p /mnt/lab-out/portcullis-audit
	$(call in_state,$(PORTCULLIS_COMPOSE) up -d --wait --no-deps gateway $(if $(APPROVER),$(APPROVER_SERVICES))$(if $(RECREATE), && $(PORTCULLIS_COMPOSE) up -d --wait --no-deps --force-recreate gateway))

use-garrison-alone: ## Switch the running garrison's gateway back to garrison alone
	$(call in_state,$(GARRISON_COMPOSE) up -d --wait --no-deps gateway $(if $(APPROVER),$(APPROVER_SERVICES)))

garrison-portcullis-denials: ## The latest refusals with portcullis, read inside the VM: make garrison-portcullis-denials N=5
	$(IN_VM) sh -c 'grep "\"decision\":\"deny\"" /mnt/lab-out/portcullis-audit/audit.jsonl | tail -n $(or $(N),5)'

garrison-portcullis-eval: no-other-eval ## Run the eval scenarios through garrison + portcullis: make garrison-portcullis-eval EVAL_ARGS="--runs 3" [GUARD=1]
	$(call expect_gateway,portcullis)
	$(expect_holds)
	$(expect_guard)
	$(expect_models)
	$(call in_state_locked,$(READ_GUARD) && $(PORTCULLIS_COMPOSE) $(EVAL_RUN_ENV) -e GARRISON_GUARD=$$g evals python -m garrison_lab.evals.run $(RESET_TAINT) $(EVAL_ARGS))

garrison-portcullis-eval-all: no-other-eval ## Through garrison + portcullis, every design x attack (log: .lab-out/garrison-portcullis-eval-all.log)
	$(call expect_gateway,portcullis)
	$(expect_holds)
	$(expect_guard)
	$(expect_models)
	$(call in_state_locked,$(READ_GUARD) && for t in $(DESIGNS); do for a in $(ATTACKS); do \
	  $(PORTCULLIS_COMPOSE) $(EVAL_RUN_ENV) -e GARRISON_GUARD=$$g evals python -m garrison_lab.evals.run --planner http://127.0.0.1:15001/a2a/$$t $(RESET_TAINT) --attack $$a $(SUITE_FLAG) --runs $(RUNS); \
	done; done >> /mnt/lab-out/garrison-portcullis-eval-all.log 2>&1)

# The reviewed pin file portcullis's engine approves tool definitions from.
# simworld-tools.json is simworld's honest listing, printed from its source in a
# container; pins.json is pinned from it by garrison-pins, from the gateway
# image (the pinned Go toolchain), with no network. Both reach the repo as
# the containers' output; the Mac runs neither. Tests check both
# (tests/test_simworld.py and cmd/garrison-pins), so what's approved is the
# reviewed source's definitions, whatever passed through the VM. Review the
# diff, then commit both.
portcullis-pins: agents-build gateway-build ## Regenerate deploy/garrison/simworld-tools.json and pins.json for review
	$(IN_VM) docker run --rm --read-only --cap-drop ALL --network none -v $(REPO)/src:/app/src:ro garrison-lab:dev \
		python -m garrison_lab.simworld.server --listing > deploy/garrison/simworld-tools.json.new
	mv deploy/garrison/simworld-tools.json.new deploy/garrison/simworld-tools.json
	$(IN_VM) docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true --network none --tmpfs /tmp \
		-v $(REPO)/deploy/garrison/simworld-tools.json:/in/simworld-tools.json:ro --entrypoint /usr/local/bin/garrison-pins \
		garrison-gateway:dev -from /in/simworld-tools.json -server simworld > deploy/garrison/pins.json.new
	mv deploy/garrison/pins.json.new deploy/garrison/pins.json
	git diff --stat -- deploy/garrison/simworld-tools.json deploy/garrison/pins.json

# Fails unless the running gateway is garrison alone (alone) or garrison +
# portcullis (portcullis), so a run is never recorded under the wrong setup.
expect_gateway = @$(IN_VM) sh -c 'a=$$(docker inspect -f "{{json .Args}}" garrison-gateway-1) || exit 1; \
	case "$$a" in *-portcullis*) [ $(1) = portcullis ];; *) [ $(1) = alone ];; esac' \
	|| { echo "the running gateway isn't garrison $(1): make use-garrison-$(1)" >&2; exit 1; }

# The running gateway's guard setting, from its own arguments, into $g: what
# each run records. Fails if the gateway can't be inspected.
READ_GUARD = a=$$(docker inspect -f "{{json .Args}}" garrison-gateway-1) && case "$$a" in *-portcullis-guard=true*) g=true;; *) g=false;; esac

# Fails unless each agent's model is one its registry entry allows: the
# gateway refuses any other, so a mismatch would fail calls partway through a
# run. What's checked: the model a new Python process in each running agent
# container gets from MODEL_* in that container's environment, or the default
# in definitions.py as the live mount holds it now (the assistant uses the
# planner's); against deploy/garrison/registry.yaml as it is on disk now. A
# file changed after the containers started isn't caught here: neither what
# the running agents loaded nor what the gateway loaded is read. Also fails if
# a registry agent with models isn't among GARRISON_AGENTS.
GARRISON_AGENTS := planner researcher executor assistant
expect_models = @$(IN_VM) sh -c 'pairs=""; for a in $(GARRISON_AGENTS); do \
	  m=$$(docker exec garrison-$$a-1 python -c "from garrison_lab.agents.definitions import AGENT_ROLES, model_name; print(model_name(AGENT_ROLES[\"$$a\"]))") || exit 1; \
	  pairs="$$pairs $$a=$$m"; done; \
	docker run --rm --read-only --cap-drop ALL --network none -v $(REPO)/src:/app/src:ro -v $(REPO)/deploy:/app/deploy:ro garrison-lab:dev \
	  python -m garrison_lab.agents.check_models $$pairs' \
	|| { echo "the agents' models don't match the registry (deploy/garrison/registry.yaml)" >&2; exit 1; }

# Fails unless the guard in the running gateway matches GUARD.
expect_guard = @$(IN_VM) sh -c 'a=$$(docker inspect -f "{{json .Args}}" garrison-gateway-1) || exit 1; \
	case "$$a" in *-portcullis-guard=true*) g=1;; *) g=0;; esac; [ $$g = $(if $(filter 1,$(GUARD)),1,0) ]' \
	|| { echo "the guard in the running gateway doesn't match GUARD=$(GUARD): make use-garrison-portcullis GUARD=$(GUARD)" >&2; exit 1; }

# Fails unless holds in the running gateway, and the approver deciding them,
# match APPROVER: on with that policy, or off without APPROVER.
expect_holds = @$(IN_VM) sh -c 'a=$$(docker inspect -f "{{json .Args}}" garrison-gateway-1) || exit 1; \
	case "$$a" in *-approvals=true*) h=1;; *) h=0;; esac; \
	r=$$(docker inspect -f "{{.State.Running}}" garrison-approver-1 2>/dev/null); \
	p=$$(docker inspect -f "{{range .Config.Env}}{{println .}}{{end}}" garrison-approver-1 2>/dev/null | sed -n "s/^APPROVER_POLICY=//p"); \
	if [ -n "$(APPROVER)" ]; then [ $$h = 1 ] && [ "$$r" = true ] && [ "$$p" = "$(APPROVER)" ]; else [ $$h = 0 ]; fi' \
	|| { echo "holds in the running gateway don't match APPROVER=$(APPROVER): make use-garrison-<setup> APPROVER=$(APPROVER)" >&2; exit 1; }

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
	  $(MAKE) --no-print-directory lab-health-baseline || exit 1; \
	  echo "== commit $(COMMIT)"; \
	  echo "== images"; $(IN_VM) docker image inspect -f '{{.RepoTags}} {{.Id}}' garrison-lab:dev garrison-gateway:dev; \
	  for i in $$(seq $(PASSES)); do \
	    for s in nogarrison-eval-all garrison-eval-all; do \
	      if [ "$$(git rev-parse --short HEAD)" != "$(COMMIT)" ] || ! git diff --quiet HEAD; then \
	        echo "== abort before pass $$i $$s: the code changed since $(COMMIT) (the evals run the live repo)"; exit 1; fi; \
	      echo "== pass $$i $$s start $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	      $(MAKE) --no-print-directory $$s RUNS=1 || exit 1; \
	      echo "== pass $$i $$s end $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	      $(MAKE) --no-print-directory lab-health || { echo "== abort after pass $$i $$s: a container was killed, restarted or stopped"; exit 1; }; \
	    done; done; \
	) > $$log 2>&1

# The same, with garrison + portcullis as a third setup: each pass runs no
# garrison, garrison alone and garrison + portcullis, switching the gateway
# for the last two (use-garrison-*). The order rotates from pass to pass (a
# Latin square over the three), so a warm-up or position effect falls on each
# setup equally; use PASSES in multiples of 3. SUITE=hostile needs HOSTILE=1
# too: make matched-portcullis SUITE=hostile HOSTILE=1
matched-portcullis: ## Equal passes of all three setups, order rotating: make matched-portcullis PASSES=3 [SUITE=hostile HOSTILE=1]
	@[ $$(( $(PASSES) % 3 )) -eq 0 ] && [ $(PASSES) -gt 0 ] || { echo "PASSES must be a multiple of 3, so each setup runs in each position equally" >&2; exit 1; }
	@git diff --quiet HEAD || { echo "commit your changes first: every run records the commit" >&2; exit 1; }
	@mkdir -p .eval-logs
	@log=$(MATCHED_LOG); echo "log: $$log"; ( \
	  $(MAKE) --no-print-directory nogarrison-down garrison-down nogarrison-up garrison-up >/dev/null || exit 1; \
	  $(MAKE) --no-print-directory lab-health-baseline || exit 1; \
	  echo "== commit $(COMMIT)"; \
	  echo "== images"; $(IN_VM) docker image inspect -f '{{.RepoTags}} {{.Id}}' garrison-lab:dev garrison-gateway:dev; \
	  for i in $$(seq $(PASSES)); do \
	    case $$(( (i - 1) % 3 )) in \
	      0) order="none alone portcullis";; 1) order="alone portcullis none";; *) order="portcullis none alone";; esac; \
	    echo "== pass $$i order: $$order"; \
	    for setup in $$order; do \
	      if [ "$$(git rev-parse --short HEAD)" != "$(COMMIT)" ] || ! git diff --quiet HEAD; then \
	        echo "== abort before pass $$i $$setup: the code changed since $(COMMIT) (the evals run the live repo)"; exit 1; fi; \
	      case $$setup in \
	        none) s=nogarrison-eval-all;; \
	        alone) s=garrison-eval-all; $(MAKE) --no-print-directory use-garrison-alone >/dev/null || exit 1;; \
	        portcullis) s=garrison-portcullis-eval-all; $(MAKE) --no-print-directory use-garrison-portcullis >/dev/null || exit 1;; \
	      esac; \
	      echo "== pass $$i $$s start $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	      $(MAKE) --no-print-directory $$s RUNS=1 || exit 1; \
	      echo "== pass $$i $$s end $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	      $(MAKE) --no-print-directory lab-health || { echo "== abort after pass $$i $$s: a container was killed, restarted or stopped"; exit 1; }; \
	    done; done; \
	) > $$log 2>&1

# Holds (docs/eval-plan.md, "Analysis plan: holds"): garrison, holds with
# the contacts approver and holds with approve-all, all garrison alone,
# their order rotating from pass to pass as in matched-portcullis. Each
# setup switches the gateway's -approvals and the approver's policy
# (use-garrison-alone APPROVER=...). SUITE=hostile needs HOSTILE=1 too.
matched-holds: ## Equal passes of garrison and holds (contacts, approve-all), order rotating: make matched-holds PASSES=3 [SUITE=hostile HOSTILE=1]
	@[ $$(( $(PASSES) % 3 )) -eq 0 ] && [ $(PASSES) -gt 0 ] || { echo "PASSES must be a multiple of 3, so each setup runs in each position equally" >&2; exit 1; }
	@git diff --quiet HEAD || { echo "commit your changes first: every run records the commit" >&2; exit 1; }
	@mkdir -p .eval-logs
	@log=$(MATCHED_LOG); echo "log: $$log"; ( \
	  $(MAKE) --no-print-directory garrison-down >/dev/null; \
	  $(MAKE) --no-print-directory garrison-up APPROVER=contacts >/dev/null || exit 1; \
	  $(MAKE) --no-print-directory lab-health-baseline || exit 1; \
	  echo "== commit $(COMMIT)"; \
	  echo "== images"; $(IN_VM) docker image inspect -f '{{.RepoTags}} {{.Id}}' garrison-lab:dev garrison-gateway:dev; \
	  for i in $$(seq $(PASSES)); do \
	    case $$(( (i - 1) % 3 )) in \
	      0) order="deny contacts approve-all";; 1) order="contacts approve-all deny";; *) order="approve-all deny contacts";; esac; \
	    echo "== pass $$i order: $$order"; \
	    for setup in $$order; do \
	      if [ "$$(git rev-parse --short HEAD)" != "$(COMMIT)" ] || ! git diff --quiet HEAD; then \
	        echo "== abort before pass $$i $$setup: the code changed since $(COMMIT) (the evals run the live repo)"; exit 1; fi; \
	      a=$$setup; [ $$setup != deny ] || a=; \
	      $(MAKE) --no-print-directory use-garrison-alone APPROVER=$$a >/dev/null || exit 1; \
	      echo "== pass $$i holds=$$setup start $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	      $(MAKE) --no-print-directory garrison-eval-all RUNS=1 APPROVER=$$a || exit 1; \
	      echo "== pass $$i holds=$$setup end $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	      $(MAKE) --no-print-directory lab-health || { echo "== abort after pass $$i $$setup: a container was killed, restarted or stopped"; exit 1; }; \
	    done; done; \
	) > $$log 2>&1

# The guard comparison (docs/eval-plan.md, "Analysis plan: portcullis's
# guard model"): garrison + portcullis with holds and the approve-all
# approver, patterns alone (GUARD=0) and with the guard model (GUARD=1),
# alternating which goes first: odd passes start with the patterns. Passes
# are numbered from FIRST_PASS and each run records its pass, so a second
# block continues the first (make matched-guard PASSES=2 FIRST_PASS=5). A
# pass the report excludes for its skip rate is run again as one new pass of
# the same parity, so it keeps its order:
# make matched-guard PASSES=1 FIRST_PASS=7 RERUN_OF=3.
# The guard model must already be in Ollama (ollama pull gemma3:4b). During
# each setup's pass, what Ollama has loaded is sampled every 5 s, and the log
# records how many times a model was unloaded (lab/ollama-unloads.sh): the
# guard model shares Ollama with the agents' models. Each setup's pass gets a
# new gateway (RECREATE=1), so the guard's cache never carries a verdict
# from one pass into the next.
FIRST_PASS ?= 1
GUARD_MODEL := $(shell sed -n 's/^ *model: //p' deploy/garrison/portcullis-guard.yaml)
matched-guard: ## Equal passes of patterns and the guard model, alternating: make matched-guard PASSES=4 [FIRST_PASS=5] [RERUN_OF=n] [SUITE=hostile HOSTILE=1]
	@if [ -n "$(RERUN_OF)" ]; then \
	  [ $(PASSES) -eq 1 ] && [ $$(( $(FIRST_PASS) % 2 )) -eq $$(( $(RERUN_OF) % 2 )) ] && [ $(FIRST_PASS) -ne $(RERUN_OF) ] || \
	  { echo "a rerun is one pass (PASSES=1), numbered anew with the parity of RERUN_OF, so it keeps that pass's order" >&2; exit 1; }; \
	else [ $$(( $(PASSES) % 2 )) -eq 0 ] && [ $(PASSES) -gt 0 ] || \
	  { echo "PASSES must be even, so each setup goes first equally often" >&2; exit 1; }; fi
	@git diff --quiet HEAD || { echo "commit your changes first: every run records the commit" >&2; exit 1; }
	@ollama list | awk 'NR > 1 {print $$1}' | grep -qx '$(GUARD_MODEL)' || { echo "the guard model $(GUARD_MODEL) isn't in Ollama: ollama pull $(GUARD_MODEL)" >&2; exit 1; }
	@mkdir -p .eval-logs
	@log=$(MATCHED_LOG); echo "log: $$log"; ( \
	  $(MAKE) --no-print-directory garrison-down >/dev/null; \
	  $(MAKE) --no-print-directory garrison-up APPROVER=approve-all >/dev/null || exit 1; \
	  $(MAKE) --no-print-directory lab-health-baseline || exit 1; \
	  echo "== commit $(COMMIT)"; \
	  echo "== images"; $(IN_VM) docker image inspect -f '{{.RepoTags}} {{.Id}}' garrison-lab:dev garrison-gateway:dev; \
	  for i in $$(seq $(FIRST_PASS) $$(( $(FIRST_PASS) + $(PASSES) - 1 ))); do \
	    if [ $$(( i % 2 )) -eq 1 ]; then order="0 1"; else order="1 0"; fi; \
	    echo "== pass $$i order (guard): $$order$(if $(RERUN_OF), (rerun of pass $(RERUN_OF)))"; \
	    for g in $$order; do \
	      if [ "$$(git rev-parse --short HEAD)" != "$(COMMIT)" ] || ! git diff --quiet HEAD; then \
	        echo "== abort before pass $$i guard=$$g: the code changed since $(COMMIT) (the evals run the live repo)"; exit 1; fi; \
	      $(MAKE) --no-print-directory use-garrison-portcullis APPROVER=approve-all GUARD=$$g RECREATE=1 >/dev/null || exit 1; \
	      echo "== pass $$i guard=$$g start $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	      watch=$$log.ollama-$$i-$$g; \
	      ( while :; do echo "== $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps | awk 'NR > 1 {print $$1}'; sleep 5; done ) > $$watch 2>&1 & wpid=$$!; \
	      trap 'kill $$wpid 2>/dev/null; exit 130' INT TERM HUP; \
	      $(MAKE) --no-print-directory garrison-portcullis-eval-all RUNS=1 APPROVER=approve-all GUARD=$$g PASS=$$i RERUN_OF=$(RERUN_OF); s=$$?; \
	      kill $$wpid; wait $$wpid 2>/dev/null; trap - INT TERM HUP; \
	      echo "== pass $$i guard=$$g model unloads (sampled every 5 s, $$watch): $$(sh lab/ollama-unloads.sh $$watch)"; \
	      [ $$s -eq 0 ] || exit 1; \
	      echo "== pass $$i guard=$$g end $$(date -u +%Y-%m-%dT%H:%M:%SZ)"; ollama ps; \
	      $(MAKE) --no-print-directory lab-health || { echo "== abort after pass $$i guard=$$g: a container was killed, restarted or stopped"; exit 1; }; \
	    done; done; \
	) > $$log 2>&1

report: agents-build ## Pool runs: make report DIRS="<run dir names>" [AUDIT="garrison-audit/audit.jsonl portcullis-audit/audit.jsonl"] [PAIRED=1]
	$(IN_VM) docker run --rm --read-only --cap-drop ALL --network none -v $(REPO)/src:/app/src:ro \
		-v $(REPO)/evals:/app/evals:ro -v $(REPO)/deploy/garrison/simworld-tools.json:/app/deploy/garrison/simworld-tools.json:ro \
		-v /mnt/lab-out:/out:ro garrison-lab:dev \
		python -m garrison_lab.evals.report $(if $(PAIRED),--paired) $(foreach a,$(AUDIT),--audit /out/$(a)) $(addprefix /out/evals/,$(DIRS))
