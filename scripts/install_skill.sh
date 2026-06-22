#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
SKILL_SRC="$REPO_ROOT/.opencode/skill/cna-review"
SKILL_DST_DIR="$HOME/.config/opencode/skill"
SKILL_DST="$SKILL_DST_DIR/cna-review"

if [ ! -d "$SKILL_SRC" ]; then
    echo "ERROR: Skill source not found at $SKILL_SRC"
    exit 1
fi

mkdir -p "$SKILL_DST_DIR"

if [ -L "$SKILL_DST" ]; then
    echo "Removing existing symlink at $SKILL_DST"
    rm "$SKILL_DST"
elif [ -d "$SKILL_DST" ]; then
    echo "ERROR: $SKILL_DST already exists and is not a symlink. Remove it first."
    exit 1
fi

ln -s "$SKILL_SRC" "$SKILL_DST"
echo "Skill installed: $SKILL_DST -> $SKILL_SRC"
echo ""
echo "Restart opencode for the skill to take effect."
