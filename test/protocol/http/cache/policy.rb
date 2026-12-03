# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http/cache/policy"
require "protocol/http/headers"

describe Protocol::HTTP::Cache::Policy do
	with "multiple cache-control fields" do
		let(:headers) do
			Protocol::HTTP::Headers.new([
				["cache-control", "public"],
				["cache-control", "max-age=60"],
				["cache-control", "s-maxage=30"],
			])
		end
		
		let(:policy) {subject.from_headers(headers)}
		
		it "retains the raw field values" do
			expect(policy.values).to be == ["public", "max-age=60", "s-maxage=30"]
		end
		
		it "merges directives for decisions" do
			expect(policy.storage).to be == :shared
			expect(policy.max_age).to be == 60
			expect(policy.s_maxage).to be == 30
			expect(policy.freshness_lifetime).to be == 30
		end
	end
	
	with "private overrides a shared lifetime" do
		let(:policy) {subject.new(["public", "max-age=60", "private"])}
		
		it "is private rather than shared" do
			expect(policy.storage).to be == :private
			expect(policy.shared?).to be == false
			expect(policy.storable?).to be == true
		end
	end
	
	with "no-store" do
		let(:policy) {subject.new(["public", "max-age=60", "no-store"])}
		
		it "is neither storable nor shareable" do
			expect(policy.storage).to be == :no_store
			expect(policy.storable?).to be == false
			expect(policy.shared?).to be == false
		end
	end
	
	with "no-cache" do
		let(:policy) {subject.new(["public", "max-age=60", "no-cache"])}
		
		it "remains shareable but always revalidates" do
			expect(policy.storage).to be == :shared
			expect(policy.shared?).to be == true
			expect(policy.fresh?(0)).to be == false
			expect(policy.fresh?(59)).to be == false
			expect(policy.revalidation_reason).to be == :no_cache
		end
	end
	
	with "max-age=0" do
		let(:policy) {subject.new(["public", "max-age=0"])}
		
		it "is immediately stale" do
			expect(policy.shared?).to be == true
			expect(policy.fresh?(0)).to be == false
			expect(policy.revalidation_reason).to be == :zero_freshness
		end
	end
	
	with "a shared lifetime" do
		let(:policy) {subject.new(["public", "max-age=60"])}
		
		it "is fresh before the lifetime and stale after it" do
			expect(policy.fresh?(0)).to be == true
			expect(policy.fresh?(59)).to be == true
			expect(policy.fresh?(60)).to be == false
			expect(policy.revalidation_reason).to be == :stale
		end
	end
	
	with "no explicit lifetime" do
		let(:policy) {subject.new(["public"])}
		
		it "is not considered fresh" do
			expect(policy.storage).to be == :shared
			expect(policy.fresh?(0)).to be == false
		end
	end
end
