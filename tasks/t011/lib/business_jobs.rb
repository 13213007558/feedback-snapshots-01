# frozen_string_literal: true

# Business pieces for the T011 cutover reconstruction.
#
# Every job writes external artifacts under T011_ART_DIR so the terminal
# evidence package can tie a GoodJob execution segment (PostgreSQL row) to a
# concrete external product with a sha256 digest.

require 'json'
require 'digest'
require 'fileutils'
require 'time'

module T011
  module Jobs
    RUN_ID = ENV['T011_RUN_ID'] || ENV['LAB_EXPERIMENT'] || 'local'
    TASK_ROOT = File.expand_path('..', __dir__)
    RUN_DIR = ENV['T011_RUN_DIR'] || File.join(TASK_ROOT, 'runs', RUN_ID)
    ART_DIR = ENV['T011_ART_DIR'] || File.join(RUN_DIR, 'artifacts')
    HEARTBEAT_INTERVAL = 1.0

    def self.append_jsonl(relative_path, record)
      path = File.join(RUN_DIR, relative_path)
      FileUtils.mkdir_p(File.dirname(path))
      File.open(path, 'a') do |file|
        file.flock(File::LOCK_EX)
        file.write(JSON.generate(record) + "\n")
        file.flush
        file.flock(File::LOCK_UN)
      end
    end

    def self.write_json_atomic(path, object)
      FileUtils.mkdir_p(File.dirname(path))
      temporary = "#{path}.tmp-#{Process.pid}-#{Thread.current.object_id}"
      File.write(temporary, JSON.pretty_generate(object))
      File.rename(temporary, path)
    end

    # Deterministic canonical business payload: identical for the old-side and
    # new-side copies of the same business key, proving they are the same
    # business item even though execution ids/provenance differ.
    def self.canonical_payload(business_key, kind)
      {
        'schema' => 't011-business/v1',
        'business_key' => business_key,
        'kind' => kind,
        'unit' => 'cutover-delivery',
        'amount' => 1,
        'business_window' => '2026-12-11T19:43:00+08:00'
      }
    end

    def self.payload_digest(payload)
      Digest::SHA256.hexdigest(JSON.generate(payload.sort.to_h))
    end

    class BusinessJob < ActiveJob::Base
      queue_as :t011

      # @param payload [Hash] string-keyed { business_key, kind, duration }
      def perform(payload)
        payload = payload.transform_keys(&:to_s)
        business_key = payload['business_key']
        kind = payload['kind']
        duration = payload['duration'].to_i

        started_mono = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        started_wall = Time.now.utc.iso8601(3)
        side = ENV['T011_SIDE'] || 'unknown'
        worker_tag = ENV['T011_WORKER_TAG'] || 'unknown'
        pid = Process.pid
        active_job_id = respond_to?(:job_id) ? job_id : nil

        T011::Jobs.append_jsonl('events.jsonl', {
          'ts' => Time.now.utc.iso8601(3), 'mono' => started_mono.round(3),
          'run' => ENV['T011_RUN_ID'], 'role' => "job:#{worker_tag}", 'type' => 'job-perform-start',
          'business_key' => business_key, 'kind' => kind, 'side' => side, 'pid' => pid,
          'active_job_id' => active_job_id, 'duration_s' => duration
        })

        claim = {
          'business_key' => business_key,
          'kind' => kind,
          'side' => side,
          'worker_tag' => worker_tag,
          'pid' => pid,
          'active_job_id' => active_job_id,
          'started_at' => started_wall,
          'started_mono' => started_mono.round(3),
          'planned_duration_s' => duration
        }
        claim_path = File.join(ART_DIR, 'claims', "#{business_key}--#{side}--#{worker_tag}--#{pid}.claim.json")
        FileUtils.mkdir_p(File.dirname(claim_path))
        File.write(claim_path, JSON.pretty_generate(claim))

        sequence = 0
        loop do
          elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_mono
          break if elapsed >= duration

          sequence += 1
          T011::Jobs.append_jsonl(
            File.join('artifacts', 'heartbeats', "#{business_key}.jsonl"),
            {
              'ts' => Time.now.utc.iso8601(3),
              'mono' => elapsed.round(3),
              'business_key' => business_key, 'side' => side, 'worker_tag' => worker_tag,
              'pid' => pid, 'seq' => sequence
            }
          )
          sleep [HEARTBEAT_INTERVAL, duration - elapsed].min
        end

        finished_mono = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        runtime = (finished_mono - started_mono).round(3)
        payload_hash = T011::Jobs.canonical_payload(business_key, kind)
        digest = T011::Jobs.payload_digest(payload_hash)
        recovery_takeover = worker_tag == 'old-recovery'

        product_name = "#{business_key}.#{side}.#{worker_tag}.product.json"
        product_path = File.join(ART_DIR, 'products', product_name)
        product = {
          'business_key' => business_key,
          'status' => 'completed',
          'canonical_payload' => payload_hash,
          'business_payload_sha256' => digest,
          'produced_by' => {
            'side' => side,
            'worker_tag' => worker_tag,
            'pid' => pid,
            'active_job_id' => active_job_id,
            'recovery_takeover' => recovery_takeover
          },
          'produced_at' => Time.now.utc.iso8601(3),
          'runtime_s' => runtime
        }
        FileUtils.mkdir_p(File.dirname(product_path))
        File.write(product_path, JSON.pretty_generate(product))
        product_sha = Digest::SHA256.file(product_path).hexdigest

        result = {
          'business_key' => business_key,
          'kind' => kind,
          'side' => side,
          'worker_tag' => worker_tag,
          'pid' => pid,
          'active_job_id' => active_job_id,
          'started_at' => started_wall,
          'finished_at' => Time.now.utc.iso8601(3),
          'runtime_s' => runtime,
          'planned_duration_s' => duration,
          'recovery_takeover' => recovery_takeover,
          'business_payload_sha256' => digest,
          'product' => { 'path' => "artifacts/products/#{product_name}", 'bytes' => File.size(product_path), 'sha256' => product_sha },
          'outcome' => 'succeeded'
        }
        result_name = "#{business_key}.#{side}.#{worker_tag}.result.json"
        result_path = File.join(ART_DIR, 'results', result_name)
        T011::Jobs.write_json_atomic(result_path, result)

        T011::Jobs.append_jsonl('events.jsonl', {
          'ts' => Time.now.utc.iso8601(3), 'mono' => finished_mono.round(3),
          'run' => ENV['T011_RUN_ID'], 'role' => "job:#{worker_tag}", 'type' => 'job-perform-finish',
          'business_key' => business_key, 'side' => side, 'worker_tag' => worker_tag, 'pid' => pid,
          'runtime_s' => runtime, 'result' => "artifacts/results/#{result_name}",
          'business_payload_sha256' => digest
        })

        result
      end
    end

    # Continuous healthy-write workload against the NEW database. The enqueue
    # path is the real GoodJob ActiveJob adapter write into good_jobs;
    # the executed ping appends one execution receipt.
    class LoadPingJob < ActiveJob::Base
      queue_as :t011_load

      def perform(payload)
        seq = payload['seq']
        T011::Jobs.append_jsonl('ping-executions.jsonl', {
          'ts' => Time.now.utc.iso8601(3),
          'seq' => seq,
          'pid' => Process.pid,
          'worker_tag' => ENV['T011_WORKER_TAG'] || 'new-primary'
        })
        true
      end
    end
  end
end
