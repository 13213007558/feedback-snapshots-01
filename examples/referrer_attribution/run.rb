# frozen_string_literal: true

require_relative "build"
require_relative "check"

# Single entry point: rebuild artifacts, validate them, and prove the
# validator rejects known false-attribution mutations.
directory = File.expand_path("artifacts", __dir__)
data = ReferrerAttribution::Build.write(directory)
violations = ReferrerAttribution::Checker.new(data).check!
failures = ReferrerAttribution.self_test(data)

artifact_violations = ReferrerAttribution.check_artifacts(directory)

if violations.empty? && failures.empty? && artifact_violations.empty?
  puts "referrer attribution checks passed"
  puts "artifacts: #{directory}"
else
  violations.each { |violation| warn JSON.generate(violation) }
  artifact_violations.each { |violation| warn JSON.generate(violation) }
  failures.each { |failure| warn failure }
  exit 1
end
