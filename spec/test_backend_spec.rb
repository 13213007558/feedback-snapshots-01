require 'helper'

describe Delayed::Backend::Test::Job do
  it_should_behave_like 'a delayed_job backend'

  describe '#reload' do
    it 'causes the payload object to be reloaded' do
      job = 'foo'.delay.length
      o = job.payload_object
      expect(o.object_id).not_to eq(job.reload.payload_object.object_id)
    end
  end

  describe 'queue authorization' do
    def worker_for(queue, name)
      Delayed::Worker.new(:queues => [queue]).tap { |worker| worker.name = name }
    end

    before do
      Delayed::Worker.delay_jobs = true
      Delayed::Worker.default_queue_name = nil
      Delayed::Job.delete_all
      SimpleJob.runs = 0
    end

    after do
      Delayed::Worker.reset
    end

    it 'keeps queue filters on the worker and locks only the authorized job' do
      maintenance = worker_for('maintenance', 'maintenance-worker')
      reports = worker_for('reports', 'reports-worker')
      maintenance_job = Delayed::Job.enqueue(SimpleJob.new, :queue => 'maintenance')
      reports_job = Delayed::Job.enqueue(SimpleJob.new, :queue => 'reports')

      expect(maintenance.queues).to eq(['maintenance'])
      expect(reports.queues).to eq(['reports'])
      expect(Delayed::Worker.queues).to be_empty

      expect(Delayed::Job.reserve(maintenance)).to eq(maintenance_job)
      expect(maintenance_job.locked_by).to eq('maintenance-worker')
      expect(reports_job.locked_by).to be_nil

      expect(Delayed::Job.reserve(reports)).to eq(reports_job)
      expect(reports_job.locked_by).to eq('reports-worker')

      maintenance.work_off
      reports.work_off
      expect(SimpleJob.runs).to eq(2)
    end

    it 'releases a lock when the queue changed before the lock and leaves retry state untouched' do
      job = Delayed::Job.enqueue(SimpleJob.new, :queue => 'maintenance')
      maintenance = worker_for('maintenance', 'maintenance-worker')
      reports = worker_for('reports', 'reports-worker')

      allow(job).to receive(:lock_exclusively!).and_wrap_original do |original, *args|
        job.queue = 'reports'
        original.call(*args)
      end

      expect(Delayed::Job.reserve(maintenance)).to be_nil
      expect(job.locked_by).to be_nil
      expect(job.locked_at).to be_nil
      expect(job.attempts).to eq(0)
      expect(job.failed_at).to be_nil
      expect(SimpleJob.runs).to eq(0)

      expect(Delayed::Job.reserve(reports)).to eq(job)
      expect(job.locked_by).to eq('reports-worker')

      reports.work_off
      expect(SimpleJob.runs).to eq(1)
      expect(Delayed::Job.count).to eq(0)
    end
  end
end
