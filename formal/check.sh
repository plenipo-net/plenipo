#!/usr/bin/env bash
# Runs every command of the Alloy models in formal/ and fails unless each `check` finds no counterexample
# (UNSAT) and each `run` finds an instance (SAT). Needs Java 17 or later.
#
#   formal/check.sh [model.als ...]        default: every .als file in formal/
#
# ALLOY_JAR points to org.alloytools.alloy.dist 6.2.0; without it the jar is downloaded from Maven Central and
# checked against its SHA-256.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
jar="${ALLOY_JAR:-$here/.alloy/org.alloytools.alloy.dist-6.2.0.jar}"
sha256="6037cbeee0e8423c1c468447ed10f5fcf2f2743a2ffc39cb1c81f2905c0fdb9d"
if [ ! -f "$jar" ]; then
  mkdir -p "$(dirname "$jar")"
  curl -fsSL -o "$jar" https://repo1.maven.org/maven2/org/alloytools/org.alloytools.alloy.dist/6.2.0/org.alloytools.alloy.dist-6.2.0.jar
fi
echo "$sha256  $jar" | sha256sum -c --quiet

models=("$@")
[ ${#models[@]} -gt 0 ] || models=("$here"/*.als)
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
status=0
for model in "${models[@]}"; do
  name="$(basename "$model" .als)"
  echo "== $name"
  i=0
  # One JVM per command: the native solver writes its own progress to the same stream, so the result is the
  # last SAT or UNSAT of that command's output.
  while read -r kind cmd; do
    start=$(date +%s)
    # glucose is bundled for linux, macOS and Windows; -n keeps only instances without integer overflow.
    result="$(java -jar "$jar" exec -n -s glucose -t none -c "$i" -o "$out/$name-$i" "$model" 2>&1 | tr -d '\000' | grep -aoE '\b(UN)?SAT\b' | tail -1 || true)"
    printf '%-6s %-30s %-6s %ss\n' "$kind" "$cmd" "${result:-none}" "$(( $(date +%s) - start ))"
    if [ "$kind" = check ] && [ "$result" != UNSAT ]; then echo "  counterexample, or no result"; status=1; fi
    if [ "$kind" = run ] && [ "$result" != SAT ]; then echo "  no instance, or no result"; status=1; fi
    i=$((i + 1))
  done < <(grep -oE '^(check|run) [A-Za-z0-9_]+' "$model")
done
exit $status
