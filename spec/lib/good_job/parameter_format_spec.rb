# frozen_string_literal: true

require 'rails_helper'

RSpec.describe GoodJob::ParameterFormat do
  after do
    described_class.reset_registry!
  end

  describe '.resolve' do
    it 'passes a standard ActiveJob envelope through with wire arguments intact' do
      data = {
        'job_class' => 'TestJob',
        'job_id' => 'standard-1',
        'arguments' => ['request-1', { 'template' => 'zip', 'tags' => %w[a b] }],
      }

      resolved = described_class.resolve(data)

      expect(ActiveJob::Arguments.deserialize(resolved['arguments'])).to eq(
        ['request-1', { 'template' => 'zip', 'tags' => %w[a b] }]
      )
      expect(data['arguments']).to eq(['request-1', { 'template' => 'zip', 'tags' => %w[a b] }])
      expect(resolved).not_to be(data)
    end

    it 'decodes a registered legacy generation and re-serializes canonical arguments' do
      described_class.register('archive-params/legacy-v1', generation: 'legacy') do |job_data|
        payload = job_data['arguments']['archive']
        [payload['req'], { 'template' => payload['fmt'], 'body' => payload['data'] }]
      end

      data = {
        'job_class' => 'ArchiveExportJob',
        'job_id' => 'pair-legacy',
        'arguments' => { 'archive' => { 'req' => 'ARCH-0001', 'fmt' => 'legacy-zip', 'data' => 'LEGACY' } },
      }
      described_class.stamp(data, 'archive-params/legacy-v1', generation: 'legacy')

      args = ActiveJob::Arguments.deserialize(described_class.resolve(data)['arguments'])

      expect(args).to eq(['ARCH-0001', { 'template' => 'legacy-zip', 'body' => 'LEGACY' }])
      expect(data['arguments']).to include('archive' => a_hash_including('req' => 'ARCH-0001'))
    end

    it 'decodes the newer generation for the same business number with different parameters' do
      described_class.register('archive-params/new-v2', generation: 'new') do |job_data|
        payload = job_data['arguments']['archive_params']
        [payload['requestNumber'], { 'template' => payload['profile'], 'body' => payload['bundle'] }]
      end

      data = {
        'job_class' => 'ArchiveExportJob',
        'job_id' => 'pair-new',
        'arguments' => { 'archive_params' => { 'requestNumber' => 'ARCH-0001', 'profile' => 'new-tar', 'bundle' => 'NEW' } },
      }
      described_class.stamp(data, 'archive-params/new-v2', generation: 'new')

      args = ActiveJob::Arguments.deserialize(described_class.resolve(data)['arguments'])

      expect(args).to eq(['ARCH-0001', { 'template' => 'new-tar', 'body' => 'NEW' }])
    end

    it 'raises a deterministic UnsupportedParameterFormatError for an unregistered format' do
      described_class.register('archive-params/legacy-v1') { |_data| [] }
      data = {
        'job_id' => 'unknown-1',
        'arguments' => [],
        '_good_job' => { 'parameter_format' => 'archive-params/future-v9' },
      }

      expect { described_class.resolve(data) }
        .to raise_error(GoodJob::Job::UnsupportedParameterFormatError, /archive-params\/future-v9/)
    end

    it 'raises for a malformed arguments envelope' do
      expect do
        described_class.resolve({ 'job_id' => 'malformed-1', 'arguments' => { 'broken' => true } })
      end.to raise_error(GoodJob::Job::UnsupportedParameterFormatError, /"arguments" must be an Array/)

      expect do
        described_class.resolve('not-a-hash')
      end.to raise_error(GoodJob::Job::UnsupportedParameterFormatError, /must be a Hash/)
    end

    it 'requires format decoders to return an Array of arguments' do
      described_class.register('bad/decoder', decoder: ->(_job_data) { { not: 'an array' } })

      expect do
        described_class.resolve({ '_good_job' => { 'parameter_format' => 'bad/decoder' } })
      end.to raise_error(GoodJob::Job::UnsupportedParameterFormatError, /must return an Array/)
    end

    it 'reports the registered formats in the rejection message' do
      described_class.register('archive-params/legacy-v1') { |_data| [] }

      expect do
        described_class.resolve({ 'job_id' => 'j', '_good_job' => { 'parameter_format' => 'missing/v1' } })
      end.to raise_error(GoodJob::Job::UnsupportedParameterFormatError, /archive-params\/legacy-v1/)
    end
  end
end
