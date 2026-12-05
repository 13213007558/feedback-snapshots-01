require 'helper'

describe 'claim token (fencing against superseded reservations)' do
  let(:backend) { Delayed::Backend::Test::Job }
  let(:first_worker) { Delayed::Worker.new.tap { |worker| worker.name = 'worker-a' } }
  let(:second_worker) { Delayed::Worker.new.tap { |worker| worker.name = 'worker-b' } }

  before do
    Delayed::Worker.max_run_time = 2.minutes
    SimpleJob.runs = 0
    SecondRunFailingJob.runs = 0
    backend.delete_all
    backend.reset_claim_audit!
  end

  after do
    Delayed::Worker.reset
  end

  def expire_lock(job)
    job.locked_at = backend.db_time_now - Delayed::Worker.max_run_time - 1.minute
  end

  describe 'reservation' do
    it 'mints a claim token when a worker reserves a job' do
      job = backend.create(:payload_object => SimpleJob.new)
      claimed = backend.reserve(first_worker)

      expect(claimed.claim_token).not_to be_nil
      expect(backend.claim_history.last[:token]).to eq(claimed.claim_token)
      expect(backend.claim_history.last[:worker]).to eq('worker-a')
    end

    it 'mints a distinct token when an expired job is re-claimed' do
      job = backend.create(:payload_object => SimpleJob.new)
      first_claim = backend.reserve(first_worker)
      original_token = first_claim.claim_token

      expire_lock(first_claim)
      second_claim = backend.reserve(second_worker)

      expect(second_claim).to eq(job)
      expect(second_claim.claim_token).not_to eq(original_token)
      expect(job.claim_token).to eq(second_claim.claim_token)
      expect(backend.claim_history.map { |entry| entry[:token] }.uniq.size).to eq(2)
    end

    it 'captures the token on the worker and fires the :claim lifecycle event' do
      seen = nil
      worker = Delayed::Worker.new
      worker.name = 'claim-event-worker'
      Delayed::Worker.lifecycle.around(:claim) do |active_worker, job, &block|
        seen = [active_worker.name, job.id, job.claim_token]
        block.call(active_worker, job)
      end

      job = backend.create(:payload_object => SimpleJob.new)
      worker.work_off(1)

      expect(seen).to eq([worker.name, job.id, worker.claim_token])
      expect(worker.claim_token).not_to be_nil
    end
  end

  describe 'the current claim' do
    it 'completes, records the outcome and destroys the job' do
      job = backend.create(:payload_object => SimpleJob.new)
      claimed = backend.reserve(first_worker)
      first_worker.claim_token = claimed.claim_token

      expect(first_worker.run(claimed)).to eq(true)
      expect(backend.count).to eq(0)
      expect(backend.stale_claim_reports).to be_empty
      expect(backend.claim_history.last[:outcome]).to eq(:completed)
    end

    it 'reschedules a failure against the live claim and keeps it queryable' do
      job = backend.create(:payload_object => ErrorJob.new)
      claimed = backend.reserve(first_worker)
      first_worker.claim_token = claimed.claim_token

      expect(first_worker.run(claimed)).to eq(false)

      expect(claimed.attempts).to eq(1)
      expect(claimed.claim_token).to be_nil
      expect(claimed.run_at).to be > backend.db_time_now
      expect(backend.count).to eq(1)
      expect(backend.claim_history.last[:outcome]).to eq(:rescheduled)
    end

    it 'marks a permanently failed claim when retries are exhausted' do
      Delayed::Worker.destroy_failed_jobs = false
      Delayed::Worker.max_attempts = 1
      job = backend.create(:payload_object => ErrorJob.new)
      claimed = backend.reserve(first_worker)
      first_worker.claim_token = claimed.claim_token

      first_worker.run(claimed)

      expect(job.reload).to be_failed
      expect(backend.claim_history.last[:outcome]).to eq(:failed)
    ensure
      Delayed::Worker.destroy_failed_jobs = true
    end
  end

  describe 'a superseded claim' do
    it 'rejects a late completion and leaves the live claim untouched' do
      job = backend.create(:payload_object => SimpleJob.new)
      old_claim = backend.reserve(first_worker)
      old_token = old_claim.claim_token
      first_worker.claim_token = old_token

      expire_lock(old_claim)
      new_claim = backend.reserve(second_worker)
      second_worker.claim_token = new_claim.claim_token

      expect(first_worker.run(old_claim)).to eq(false)

      report = backend.stale_claim_reports.last
      expect(report[:reason]).to eq('completion')
      expect(report[:presented_token]).to eq(old_token)
      expect(report[:current_token]).to eq(new_claim.claim_token)
      # the live claim is still present and owned by the second worker
      expect(backend.count).to eq(1)
      expect(job.claim_token).to eq(new_claim.claim_token)
      expect(job.locked_by).to eq('worker-b')

      # the current claim can still confirm its own state
      expect(second_worker.run(new_claim)).to eq(true)
      expect(backend.count).to eq(0)
    end

    it 'does not run error or failure callbacks for a stale result' do
      error_events = []
      Delayed::Worker.lifecycle.before(:error) { |_worker, _job| error_events << :error }
      Delayed::Worker.lifecycle.before(:failure) { |_worker, _job| error_events << :failure }

      backend.create(:payload_object => ErrorJob.new)
      old_claim = backend.reserve(first_worker)
      first_worker.claim_token = old_claim.claim_token
      expire_lock(old_claim)
      new_claim = backend.reserve(second_worker)
      second_worker.claim_token = new_claim.claim_token
      new_claim.destroy

      first_worker.run(old_claim)

      expect(error_events).to be_empty
      expect(backend.stale_claim_reports.map { |entry| entry[:reason] }).to eq(['failure'])
    end

    it 'attributes the late failure to the original claim without a retry' do
      payload = SecondRunFailingJob.new
      job = backend.create(:payload_object => payload)

      # worker A claims first
      claim_a = backend.reserve(first_worker)
      token_a = claim_a.claim_token
      first_worker.claim_token = token_a
      expect(job.claim_token).to eq(token_a)

      # the lock expires and worker B claims the same job
      expire_lock(claim_a)
      claim_b = backend.reserve(second_worker)
      token_b = claim_b.claim_token
      second_worker.claim_token = token_b
      expect(token_b).not_to eq(token_a)
      expect(backend.claim_history.size).to eq(2)

      # both claims really perform; control ordering: B finishes first
      expect(second_worker.run(claim_b)).to eq(true)
      expect(SecondRunFailingJob.runs).to eq(1)

      # original worker A reports its failing result after B has finished
      expect(first_worker.run(claim_a)).to eq(false)
      expect(SecondRunFailingJob.runs).to eq(2)

      # no retry was scheduled and B's completion removed the job
      expect(backend.count).to eq(0)
      expect(job.attempts).to eq(0)

      # A's result is recorded against the original, now stale claim
      report = backend.stale_claim_reports.last
      expect(report[:presented_token]).to eq(token_a)
      expect(report[:current_token]).to eq(token_b)
      expect(report[:reason]).to eq('failure')
      expect(report[:worker]).to eq('worker-a')

      outcomes = backend.claim_history.each_with_object({}) do |entry, memo|
        memo[entry[:token]] = entry[:outcome]
      end
      expect(outcomes[token_b]).to eq(:completed)
      expect(outcomes[token_a]).to eq(:claimed)
    end
  end

  describe 'unguarded jobs' do
    it 'keeps direct run calls without a worker token working as before' do
      job = backend.create(:payload_object => SimpleJob.new)
      worker = Delayed::Worker.new

      expect(worker.claim_token).to be_nil
      expect(worker.run(job)).to eq(true)
      expect(backend.count).to eq(0)
      expect(backend.stale_claim_reports).to be_empty
    end
  end
end
