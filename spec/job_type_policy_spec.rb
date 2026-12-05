require 'helper'

class PolicyMarkerJob
  cattr_accessor :runs
  @runs = 0
  def perform
    self.class.runs += 1
  end
end

class PolicyRetryJob < PolicyMarkerJob
  cattr_accessor :attempts_count
  @attempts_count = 0
  def perform
    self.class.attempts_count += 1
    raise 'boom' if self.class.attempts_count == 1
  end
end

describe Delayed::JobTypePolicy do
  let(:worker) { Delayed::Worker.new(:exit_on_complete => true) }

  before do
    Delayed::Backend::Test::Job.delete_all
    Delayed::Worker.maintenance_queue = 'maintenance'
    Delayed::Worker.permitted_job_types = ['PolicyMarkerJob', 'PolicyRetryJob']
    PolicyMarkerJob.runs = 0
    PolicyRetryJob.attempts_count = 0
  end

  after do
    Delayed::Worker.reset
  end

  it 'allows permitted new jobs and records real execution' do
    Delayed::Backend::Test::Job.enqueue PolicyMarkerJob.new, :queue => 'maintenance'
    worker.work_off
    expect(PolicyMarkerJob.runs).to eq(1)
    expect(Delayed::Backend::Test::Job.count).to eq(0)
  end

  it 'rejects unpermitted new jobs before they are persisted' do
    expect do
      Delayed::Backend::Test::Job.enqueue PolicyMarkerJob.new, :queue => 'maintenance'
    end.to raise_error(Delayed::DisallowedJobType)
    expect(Delayed::Backend::Test::Job.count).to eq(0)
  end

  it 'runs a pre-existing permitted job loaded from storage' do
    Delayed::Worker.permitted_job_types = nil
    Delayed::Backend::Test::Job.enqueue PolicyMarkerJob.new, :queue => 'maintenance'
    Delayed::Worker.permitted_job_types = ['PolicyMarkerJob']
    worker.work_off
    expect(PolicyMarkerJob.runs).to eq(1)
  end

  it 'preserves a pre-existing unpermitted job without executing it' do
    Delayed::Worker.permitted_job_types = nil
    Delayed::Backend::Test::Job.enqueue PolicyMarkerJob.new, :queue => 'maintenance'
    Delayed::Worker.permitted_job_types = ['PolicyRetryJob']
    Delayed::Worker.destroy_failed_jobs = true
    worker.work_off
    expect(PolicyMarkerJob.runs).to eq(0)
    expect(Delayed::Backend::Test::Job.count).to eq(1)
    expect(Delayed::Backend::Test::Job.all.first).to be_failed
  end

  it 'does not execute a retry after the allowlist is narrowed' do
    Delayed::Worker.max_attempts = 2
    Delayed::Worker.destroy_failed_jobs = false
    job = Delayed::Backend::Test::Job.enqueue PolicyRetryJob.new, :queue => 'maintenance'
    worker.run(job)
    expect(PolicyRetryJob.attempts_count).to eq(1)
    expect(job.attempts).to eq(1)

    Delayed::Worker.permitted_job_types = []
    job.run_at = Delayed::Backend::Test::Job.db_time_now - 1.minute
    worker.work_off
    expect(PolicyRetryJob.attempts_count).to eq(1)
    expect(Delayed::Backend::Test::Job.count).to eq(1)
  end

  it 'still retries an approved job and destroys it after success' do
    Delayed::Worker.max_attempts = 2
    job = Delayed::Backend::Test::Job.enqueue PolicyRetryJob.new, :queue => 'maintenance'
    worker.run(job)
    worker.run(job)
    expect(PolicyRetryJob.attempts_count).to eq(2)
    expect(Delayed::Backend::Test::Job.count).to eq(0)
  end

  it 'leaves jobs outside the maintenance queue unrestricted' do
    Delayed::Backend::Test::Job.enqueue PolicyMarkerJob.new, :queue => 'default'
    worker.work_off
    expect(PolicyMarkerJob.runs).to eq(1)
  end
end
