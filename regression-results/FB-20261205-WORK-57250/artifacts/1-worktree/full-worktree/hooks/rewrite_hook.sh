#!/usr/bin/env bash
# Controlled hook action for FB-20261205-WORK-57250: this hook genuinely writes a file.
set -eu
repo_root="$(git rev-parse --show-toplevel)"
printf '%s\n' 'hook target base line'     'hook action write: HOOK_ACTION_WRITE_FB57250' > "$repo_root/hook-target.txt"
sync
# Stay alive after the write so the interruption can only happen once the
# hook's file modification is durable and the check is still inside the
# staged-files restoration window.
sleep 30
