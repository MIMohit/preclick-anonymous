#!/usr/bin/env bash
# Long-running PreClick services, fully detached (new session + double fork), so they are not
# bound to any tool/terminal lifetime. Each service has a pidfile (process-group leader).
#   svc.sh start tunnel                          SSH tunnel to remote chat servers (auto-restart)
#   svc.sh start emu <avd> <port>                emulator: nice 20, 2 vCPU, CPU-capped 1.2 cores
#   svc.sh start run <plan> <serial> <channels>  resumable experiment runner
#   svc.sh stop <name>|all ; svc.sh status
# Logs and pidfiles: runs/_svc/
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
D="$ROOT/runs/_svc"; mkdir -p "$D"
EMU="$HOME/Library/Android/sdk/emulator/emulator"
CPULIMIT=/opt/homebrew/bin/cpulimit

daemon() {  # name, bash script
  local name="$1" script="$2"
  perl -MPOSIX -e 'exit if fork; POSIX::setsid(); exit if fork;
    open STDIN,"</dev/null"; open STDOUT,">>",$ARGV[0]; open STDERR,">&STDOUT";
    open my $p,">",$ARGV[1]; print $p getpgrp()."\n"; close $p; shift; shift; exec @ARGV' \
    "$D/$name.log" "$D/$name.pid" /bin/bash -c "$script"
  sleep 1; echo "started $name (pgid $(cat "$D/$name.pid"))"
}

alive() { [ -f "$D/$1.pid" ] && kill -0 -- "-$(cat "$D/$1.pid")" 2>/dev/null; }  # pidfile holds the pgid

stop1() {
  local n="$1"
  if alive "$n"; then
    local pg; pg=$(cat "$D/$n.pid")
    kill -TERM -- "-$pg" 2>/dev/null || true
    sleep 3; kill -KILL -- "-$pg" 2>/dev/null || true
    echo "stopped $n"
  fi
  rm -f "$D/$n.pid"
  # qemu puts itself in its own process group: kill emulator processes by AVD name too
  case "$n" in preclick_*|Pixel_*)
    if pgrep -f "qemu-system.*-avd $n( |$)" >/dev/null; then
      pkill -TERM -f "qemu-system.*-avd $n( |$)"; sleep 5
      pkill -KILL -f "qemu-system.*-avd $n( |$)" 2>/dev/null || true
      echo "killed qemu for $n"
    fi ;;
  esac
}

case "${1:-status}" in
  start)
    case "$2" in
      tunnel)
        alive tunnel && { echo "tunnel already running"; exit 0; }
        daemon tunnel "while true; do '$ROOT/pc2/servers/remote.sh' tunnel; echo \"tunnel exited \$? at \$(date +%T); restarting\"; sleep 5; done" ;;
      emu)
        avd="$3"; port="$4"
        alive "$avd" && { echo "$avd already running"; exit 0; }
        daemon "$avd" "
          '$EMU' -avd $avd -port $port -cores 2 -no-window -no-audio -no-boot-anim -no-snapshot-save -gpu host &
          epid=\$!
          for i in \$(seq 1 30); do q=\$(pgrep -f \"qemu-system.*-avd $avd \" | head -1); [ -n \"\$q\" ] && break; sleep 1; done
          # lowest scheduling priority; rendering on the host GPU (no software rendering on the CPU)
          if [ -n \"\$q\" ]; then renice -n 20 -p \$q >/dev/null; fi
          wait \$epid; echo \"emulator $avd exited \$? at \$(date +%T)\"" ;;
      run)
        plan="$3"; serial="$4"; chans="$5"; n="run_$serial"
        alive "$n" && { echo "$n already running"; exit 0; }
        daemon "$n" "cd '$ROOT'; nice -n 10 .venv/bin/python -m pc2.runner.run_plan --plan '$plan' --device $serial --channels $chans; echo \"RUNNER_FINISHED \$? at \$(date +%T)\"" ;;
      job)  # svc.sh start job <name> <shell command...>   (run from repo root, nice 10)
        n="job_$3"; shift 3
        alive "$n" && { echo "$n already running"; exit 0; }
        daemon "$n" "cd '$ROOT'; nice -n 10 $*; echo \"JOB_FINISHED \$? at \$(date +%T)\"" ;;
      *) echo "unknown service $2" >&2; exit 2 ;;
    esac ;;
  stop)
    if [ "$2" = all ]; then for f in "$D"/*.pid; do [ -e "$f" ] && stop1 "$(basename "$f" .pid)"; done
    else stop1 "$2"; fi ;;
  status)
    for f in "$D"/*.pid; do [ -e "$f" ] || continue; n=$(basename "$f" .pid)
      if alive "$n"; then echo "$n: running (pgid $(cat "$f"))"; else echo "$n: dead"; fi; done ;;
  *) echo "usage: svc.sh start tunnel|emu|run ... | stop <name>|all | status" >&2; exit 2 ;;
esac
