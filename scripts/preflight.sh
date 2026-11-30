#!/usr/bin/env bash
# Read-only environment checks. Changes nothing.
set -uo pipefail
cd "$(dirname "$0")/.."
FAIL=0; WARN=0
ok()   { printf "  \033[32mOK\033[0m    %s\n" "$*"; }
warn() { printf "  \033[33mWARN\033[0m  %s\n" "$*"; WARN=1; }
bad()  { printf "  \033[31mFAIL\033[0m  %s\n" "$*"; FAIL=1; }
MODEL=$(grep -E '^DEFAULT_MODEL=' .env 2>/dev/null | cut -d= -f2-); MODEL=${MODEL:-qwen3-coder-next:q4_K_M}
PROVIDER=$(grep -E '^AI_PROVIDER=' .env 2>/dev/null | cut -d= -f2- | tr '[:upper:]' '[:lower:]'); PROVIDER=${PROVIDER:-ollama}

echo "== Host"
[[ "$(uname -s)" == Darwin ]] && ok "macOS $(sw_vers -productVersion)" || warn "not macOS ($(uname -s)) - untested"
[[ "$(uname -m)" == arm64 ]] && ok "Apple Silicon ($(sysctl -n machdep.cpu.brand_string 2>/dev/null))" || warn "arch $(uname -m)"
mem=$(( $(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1073741824 )); ok "RAM ${mem} GB"
for t in docker python3 openssl curl jq git make; do command -v $t >/dev/null && ok "$t found" || bad "$t not found"; done
free=$(df -g . | awk 'NR==2{print $4}'); [[ ${free:-0} -ge 20 ]] && ok "disk free ${free} GB" || warn "only ${free} GB free (need ~20 GB)"

echo "== Docker"
if docker info >/dev/null 2>&1; then
  ok "Docker $(docker version --format '{{.Server.Version}}') ($(docker version --format '{{.Server.Arch}}'))"
  dmem=$(( $(docker info --format '{{.MemTotal}}') / 1073741824 ))
  [[ $dmem -ge 7 ]] && ok "Docker VM memory ${dmem} GB" || warn "Docker VM memory ${dmem} GB - Splunk needs ~4 GB; raise it in Docker Desktop > Resources"
  if docker run --rm --platform linux/amd64 alpine:3.20 uname -m 2>/dev/null | grep -q x86_64; then
    ok "linux/amd64 emulation works (required: Splunk publishes amd64-only images)"
    if docker run --rm --privileged --platform linux/arm64 alpine:3.20 sh -c 'mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc 2>/dev/null; test -e /proc/sys/fs/binfmt_misc/rosetta' 2>/dev/null; then
      ok "Rosetta binfmt handler registered (fast x86_64 emulation)"
    else
      warn "Rosetta not detected - enable Docker Desktop > Settings > General > 'Use Rosetta for x86_64/amd64 emulation'"
    fi
  else bad "cannot run linux/amd64 containers"; fi
else bad "Docker daemon not reachable - start Docker Desktop"; fi

echo "== Ports (127.0.0.1)"
LAB_PORTS=$(for c in $(docker ps --filter "name=cyberlab-" --format '{{.Names}}' 2>/dev/null); do docker port "$c"; done 2>/dev/null)
for p in 3000 8000 8001 8088 8089; do
  owner=$(lsof -nP -iTCP:$p -sTCP:LISTEN 2>/dev/null | awk 'NR==2{print $1}')
  if [[ -z "$owner" ]]; then ok "port $p free"
  elif [[ "$LAB_PORTS" == *"127.0.0.1:$p"$'\n'* || "$LAB_PORTS" == *"127.0.0.1:$p" ]]; then ok "port $p in use by this lab"
  else bad "port $p in use by '$owner'"; fi
done

if [[ "$PROVIDER" == openrouter ]]; then
echo "== OpenRouter (AI_PROVIDER=openrouter)"
KEY=$(grep -E '^OPENROUTER_API_KEY=' .env 2>/dev/null | cut -d= -f2-)
if [[ -z "$KEY" ]]; then bad "OPENROUTER_API_KEY is empty in .env (create a key at https://openrouter.ai/keys)"
else
  # Checking the key and the model list spends no tokens. The key is sent only to openrouter.ai.
  code=$(curl -s -m 15 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" https://openrouter.ai/api/v1/key)
  [[ "$code" == 200 ]] && ok "OpenRouter key accepted" || bad "OpenRouter rejected the key (HTTP $code) - check OPENROUTER_API_KEY"
fi
[[ "$MODEL" == openrouter/auto ]] && bad "DEFAULT_MODEL=openrouter/auto - pin a model, e.g. anthropic/claude-haiku-5.5"
params=$(curl -s -m 20 https://openrouter.ai/api/v1/models | jq -r --arg m "$MODEL" '.data[] | select(.id==$m) | .supported_parameters | join(",")')
if [[ -z "$params" ]]; then bad "model $MODEL is not an OpenRouter model id"
elif [[ ",$params," == *",tools,"* ]]; then ok "model $MODEL supports tool calling"
else bad "model $MODEL does not support tool calling"; fi
elif [[ "$PROVIDER" == ollama ]]; then
echo "== Ollama"
if v=$(curl -s -m 5 http://127.0.0.1:11434/api/version | jq -r .version 2>/dev/null) && [[ -n "$v" && "$v" != null ]]; then
  ok "Ollama $v on 127.0.0.1:11434"
  caps=$(curl -s -m 20 http://127.0.0.1:11434/api/show -d "{\"model\":\"$MODEL\"}" | jq -r '.capabilities // [] | join(",")')
  if [[ -z "$caps" ]]; then bad "model $MODEL not installed (ollama list)"
  elif [[ ",$caps," == *",tools,"* ]]; then ok "model $MODEL supports native tool calling ($caps)"
  else bad "model $MODEL lacks the 'tools' capability ($caps)"; fi
else bad "Ollama not reachable on 127.0.0.1:11434 (start the Ollama app)"; fi
else bad "AI_PROVIDER=$PROVIDER in .env - use ollama or openrouter"; fi

echo
[[ $FAIL -eq 0 ]] && { [[ $WARN -eq 1 ]] && echo "Preflight passed (with warnings)." || echo "Preflight passed."; } || { echo "Preflight FAILED."; exit 1; }
