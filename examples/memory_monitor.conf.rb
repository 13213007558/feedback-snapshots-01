# Example configuration for the generation-aware memory monitor.
#
# Run with:  pitchfork config.ru -c examples/memory_monitor.conf.rb
#
# The monitor samples /proc/<pid>/smaps_rollup in the monitor process only;
# it never runs in request workers and never kills processes.

worker_processes 4
timeout 60

listen "127.0.0.1:9292"

# Alert when the active generation's proportional memory exceeds 256 MiB.
# :pss apportions shared pages once across the workers of a generation, so
# old generations still draining downloads cannot inflate the new panel.
memory_alert 262_144, # 256 MiB in kB
  metric: :pss,
  scope: :current_generation,
  interval: 2.0,    # one smaps_rollup read per child every 2s
  cooldown: 30.0,   # at most one refork-candidate action per 30s
  debounce: 2,      # require two consecutive breaching samples
  status_path: "memory-status.json",
  caliber_path: "memory-caliber.json",
  withdraw_path: "memory-withdraw.json"

# Maintenance can switch the alert caliber at runtime by writing:
#   echo '{"metric":"shared","limit_kb":1048576,"scope":"all"}' > memory-caliber.json
# and switch back with:
#   echo '{"metric":"pss","limit_kb":262144,"scope":"current_generation"}' > memory-caliber.json
#
# A retracted report is removed from alerting by appending its PID/id to the
# withdrawal file, e.g. memory-withdraw.json: [{"pid": 12345}]
