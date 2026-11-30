require "database_cleaner/event_recorder"

module DatabaseCleaner
  RSpec.describe EventRecorder do
    subject(:recorder) { EventRecorder.new }

    it "starts with no events" do
      expect(recorder.events).to eq([])
    end

    it "appends recorded events in order" do
      recorder.record(event: :block_error, scope: 0)
      recorder.record(event: :clean_completed, scope: 0)

      expect(recorder.events.map { |event| event[:event] }).to \
        eq([:block_error, :clean_completed])
    end

    it "records events concurrently without losing any" do
      threads = 4.times.map do |index|
        Thread.new do
          100.times { recorder.record(event: :clean_error, scope: index) }
        end
      end
      threads.each(&:join)

      expect(recorder.events.size).to eq(400)
    end
  end
end
