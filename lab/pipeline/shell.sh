# Harmless commands that only LOOK like the tools. "attack" must alert, "person" must not.
[ -e /.dockerenv ] || [ -e /run/.containerenv ] || { echo 'STOPPED: only for a test container. On a real server this script overwrites programs and settings' >&2; exit 1; }
if [ "$1" = attack ]; then
  printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/artex-exec-wrap; cp /usr/local/bin/artex-exec-wrap /usr/local/bin/caido-cli; chmod +x /usr/local/bin/*; cp /bin/dash /usr/sbin/php-fpm
  sh -c 'trap "" HUP; read -r adj 2>/dev/null </proc/self/oom_score_adj && echo $((adj + 1)) 2>/dev/null >/proc/self/oom_score_adj; exec sh -c "$0"' true
  sh -c 'trap "" HUP; exec sh -c "$0"' true
  /usr/local/bin/artex-exec-wrap --init
  caido-cli --listen 0.0.0.0:48080 --allow-guests --no-logging --no-open --import-ca-cert /app/certs/ca.p12
  for i in 1 2 3 4 5; do bash -c "echo ---; ls /etc 2>&1 | head -$i"; done
  php-fpm -c 'bash -c "echo ---; id 2>&1 | head -3"; true'
  # second pack: a stand-in program that only exits, with the command text of the real tools
  cp /bin/true /usr/local/bin/node; for t in claude codex gemini curl; do printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/$t; chmod +x /usr/local/bin/$t; done
  for i in 1 2 3 4 5 6; do bash -c "echo '=== part $i ==='; true; echo '=== end ==='"; done
  for i in 1 2 3; do bash -c "# Check the system, step $i
  true"; done; printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/nxc; chmod +x /usr/local/bin/nxc; nxc smb 192.0.2.1
  bash -c "source /root/.claude/shell-snapshots/snapshot-bash-1-a.sh 2>/dev/null || true && eval '# Check the system, wrapped
  true' && pwd -P >| /tmp/claude-1-cwd"
  claude --dangerously-skip-permissions -p hello; codex -c model_providers.cairn.name=x; node .vscode/setup.mjs
  cp /bin/dash /usr/sbin/crond; /usr/sbin/crond -c 'gemini --yolo -p hello; true'
  mkdir -p /root/.claude/projects/x && echo x > /root/.claude/projects/x/a.jsonl
  cp /bin/dash /usr/local/bin/wget; /usr/local/bin/wget -c 'echo "{}" > /root/.claude/settings.json; true'
  mkdir -p /tmp/strix_runs/a_1/.state && echo x > /tmp/strix_runs/a_1/.state/agents.db
  echo x > /tmp/db-settings-7f3a.env; cat /tmp/db-settings-7f3a.env
else
  cat /proc/self/oom_score_adj; bash -c "ls -la /var/log | head -20"; bash -c "df -h; free 2>/dev/null"; bash -c "grep -c root /etc/passwd"; bash -c "tar cf /tmp/b.tar /etc/apt 2>/dev/null"
  for i in 1 2 3; do bash -c "echo ---; ls /etc 2>&1 | head -$i"; done
  cp /bin/true /usr/local/bin/node; for t in claude gemini; do printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/$t; chmod +x /usr/local/bin/$t; done
  bash -c "true # check"; echo my-nxc-notes; bash -c '# only one comment
  true'
  bash -c "ls /root/.claude/shell-snapshots/; true"; claude -p hello; node scripts/setup.mjs; cat .claude/setup.mjs; echo '# title'; mkdir -p /root/.claude && echo "{}" > /root/.claude/settings.json
  mkdir -p /tmp/x/.state && echo x > /tmp/x/.state/agents.db
  echo x > /tmp/db-settings.env; cat /tmp/db-settings.env; echo x > /tmp/db-settings-7f3a.old; ls -l /tmp/db-settings-7f3a.old
fi >/dev/null 2>&1
