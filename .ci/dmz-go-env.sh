# The pinned ZT modules are published in Factory under their original Go
# module names. Route only these repositories and keep checked-in go.sum.
export GOWORK=off GIT_TERMINAL_PROMPT=0
dmz_modules=github.com/hanzozt/sdk-golang,github.com/hanzozt/transport/v2
export GONOPROXY="$dmz_modules,${GONOPROXY:-${GOPRIVATE:-}}"
export GONOSUMDB="$dmz_modules,${GONOSUMDB:-${GOPRIVATE:-}}"
# Append without clobbering scoped dependency settings installed by CI.
for dmz_repo in sdk-golang transport; do
  export "GIT_CONFIG_KEY_${GIT_CONFIG_COUNT:-0}=url.https://factory.hanzo.ai/hanzozt/$dmz_repo.insteadOf"
  export "GIT_CONFIG_VALUE_${GIT_CONFIG_COUNT:-0}=https://github.com/hanzozt/$dmz_repo"
  export GIT_CONFIG_COUNT=$((${GIT_CONFIG_COUNT:-0} + 1))
done
unset dmz_modules dmz_repo
