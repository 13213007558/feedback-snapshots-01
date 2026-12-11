# frozen_string_literal: true

require 'rails_helper'

RSpec.describe GoodJob::Job, 'versioned ActiveJob parameters' do
  let(:process_id) { SecureRandom.uuid }

  before do
    allow(GoodJob).to receive(:preserve_job_records).and_return(true)
    ActiveJob::Base.queue_adapter = GoodJob::Adapter.new(execution_mode: :external)
  end

  after do
    GoodJob::ParameterFormat.reset_registry!
  end

  def build_job_row(job_class:, serialized_params:, queue_name: 'default')
    active_job_id = SecureRandom.uuid
    described_class.create!(
      id: active_job_id,
      active_job_id: active_job_id,
      queue_name: queue_name,
      priority: 0,
      job_class: job_class,
      scheduled_at: Time.current,
      created_at: Time.current,
      updated_at: Time.current,
      serialized_params: serialized_params.merge('job_id' => active_job_id)
    )
  end

  def envelope(job_class:, arguments:, format: nil, generation: nil)
    data = {
      'job_class' => job_class,
      'queue_name' => 'default',
      'priority' => nil,
      'arguments' => arguments,
      'executions' => 0,
      'exception_executions' => {},
      'locale' => 'en',
      'timezone' => 'UTC',
      'enqueued_at' => Time.now.utc.iso8601(9),
      'scheduled_at' => nil,
    }
    GoodJob::ParameterFormat.stamp(data, format, generation: generation) if format
    data
  end

  context 'with a standard ActiveJob envelope' do
    it 'executes the original arguments without the format layer changing them' do
      performed = []
      stub_const 'T013StandardJob', Class.new(ActiveJob::Base) do
        define_method(:perform) { |request_no, params| performed << [request_no, params] }
      end

      row = build_job_row(
        job_class: 'T013StandardJob',
        serialized_params: envelope(job_class: 'T013StandardJob', arguments: ['REQ-1', { 'template' => 'zip' }])
      )

      result = described_class.perform_with_advisory_lock(lock_id: process_id)

      expect(result.unhandled_error).to be_nil
      expect(performed).to eq([['REQ-1', { 'template' => 'zip' }]])
      expect(row.reload).to have_attributes(finished_at: be_present, error: nil, executions_count: 1)
    end
  end

  context 'with registered parameter generations' do
    before do
      GoodJob::ParameterFormat.register('archive-params/legacy-v1', generation: 'legacy') do |data|
        payload = data['arguments']['archive']
        [payload['req'], { 'generation' => 'legacy', 'template' => payload['fmt'], 'body' => payload['data'] }]
      end
      GoodJob::ParameterFormat.register('archive-params/new-v2', generation: 'new') do |data|
        payload = data['arguments']['archive_params']
        [payload['requestNumber'], { 'generation' => 'new', 'template' => payload['profile'], 'body' => payload['bundle'] }]
      end

      stub_const 'T013ArchiveJob', Class.new(ActiveJob::Base) do
        cattr_accessor :performed_args, default: []
        define_method(:perform) do |request_no, params|
          self.class.performed_args << [request_no, params]
        end
      end
    end

    it 'decodes a legacy row and runs the job with the legacy original parameters' do
      row = build_job_row(
        job_class: 'T013ArchiveJob',
        serialized_params: envelope(
          job_class: 'T013ArchiveJob',
          arguments: { 'archive' => { 'req' => 'ARCH-0001', 'fmt' => 'legacy-zip', 'data' => 'LEGACY' } },
          format: 'archive-params/legacy-v1', generation: 'legacy'
        )
      )

      result = described_class.perform_with_advisory_lock(lock_id: process_id)

      expect(result.unhandled_error).to be_nil
      expect(T013ArchiveJob.performed_args).to eq(
        [['ARCH-0001', { 'generation' => 'legacy', 'template' => 'legacy-zip', 'body' => 'LEGACY' }]]
      )
      expect(row.reload.error).to be_nil
    end

    it 'keeps same-number legacy and new rows as independent executions with their own parameters' do
      legacy_row = build_job_row(
        job_class: 'T013ArchiveJob',
        serialized_params: envelope(
          job_class: 'T013ArchiveJob',
          arguments: { 'archive' => { 'req' => 'ARCH-0001', 'fmt' => 'legacy-zip', 'data' => 'LEGACY' } },
          format: 'archive-params/legacy-v1', generation: 'legacy'
        )
      )
      new_row = build_job_row(
        job_class: 'T013ArchiveJob',
        serialized_params: envelope(
          job_class: 'T013ArchiveJob',
          arguments: { 'archive_params' => { 'requestNumber' => 'ARCH-0001', 'profile' => 'new-tar', 'bundle' => 'NEW' } },
          format: 'archive-params/new-v2', generation: 'new'
        )
      )

      described_class.perform_with_advisory_lock(lock_id: process_id)
      described_class.perform_with_advisory_lock(lock_id: process_id)

      expect(T013ArchiveJob.performed_args).to contain_exactly(
        ['ARCH-0001', { 'generation' => 'legacy', 'template' => 'legacy-zip', 'body' => 'LEGACY' }],
        ['ARCH-0001', { 'generation' => 'new', 'template' => 'new-tar', 'body' => 'NEW' }]
      )
      expect(legacy_row.reload).to have_attributes(error: nil, executions_count: 1)
      expect(new_row.reload).to have_attributes(error: nil, executions_count: 1)
      expect(legacy_row.id).not_to eq(new_row.id)
    end
  end

  context 'with an unprocessable format' do
    before do
      stub_const 'T013ArchiveJob', Class.new(ActiveJob::Base) do
        cattr_accessor :performed_args, default: []
        define_method(:perform) { |*_args| self.class.performed_args << true }
      end
    end

    it 'rejects an unknown format deterministically without executing the job or retrying' do
      row = build_job_row(
        job_class: 'T013ArchiveJob',
        serialized_params: envelope(
          job_class: 'T013ArchiveJob',
          arguments: [],
          format: 'archive-params/future-v9', generation: 'future'
        )
      )

      result = described_class.perform_with_advisory_lock(lock_id: process_id)

      expect(result.unhandled_error).to be_a(GoodJob::Job::UnsupportedParameterFormatError)
      expect(result.unhandled_error.message).to include('archive-params/future-v9')
      expect(T013ArchiveJob.performed_args).to be_empty

      reloaded = row.reload
      expect(reloaded.finished_at).to be_present
      expect(reloaded.error).to start_with('GoodJob::Job::UnsupportedParameterFormatError:')
      expect(reloaded.executions_count).to eq(1)
      expect(reloaded.executions.count).to eq(1)
    end

    it 'rejects a malformed arguments envelope with the same deterministic boundary' do
      row = build_job_row(
        job_class: 'T013ArchiveJob',
        serialized_params: envelope(job_class: 'T013ArchiveJob', arguments: { 'broken' => true })
      )

      result = described_class.perform_with_advisory_lock(lock_id: process_id)

      expect(result.unhandled_error).to be_a(GoodJob::Job::UnsupportedParameterFormatError)
      expect(row.reload.error).to include('"arguments" must be an Array')
    end
  end
end
