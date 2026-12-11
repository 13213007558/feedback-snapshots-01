# frozen_string_literal: true

require "rails_helper"

RSpec.describe "Concurrency identity groups across identifier-format migrations" do
  before do
    ActiveJob::Base.queue_adapter = GoodJob::Adapter.new(execution_mode: :external)
    allow(GoodJob.deprecator).to receive(:warn)
  end

  def stub_identity_job(class_name = "BranchIdentityJob", limit: 2)
    stub_const class_name, (Class.new(ActiveJob::Base) do
      include GoodJob::ActiveJobExtensions::Concurrency

      good_job_concurrency_rule(
        perform_limit: limit,
        label: -> { "branch:#{arguments.first[:new_id]}" },
        apply_label: true,
        identity: -> { "branch-code:#{arguments.first[:code]}" },
        aliases: -> { ["branch:#{arguments.first[:old_id]}"] }
      )

      def perform(**_args); end
    end)
  end

  def create_good_job!(labels:, performed_at: Time.current)
    GoodJob::Job.create!(
      active_job_id: SecureRandom.uuid,
      queue_name: "default",
      job_class: "BranchIdentityJob",
      serialized_params: {},
      labels: labels,
      performed_at: performed_at,
      scheduled_at: 1.hour.ago
    )
  end

  def grant_claim!(key:, job_id:)
    GoodJob::ConcurrencyClaim.create!(
      key: key,
      job_id: job_id,
      locked_by_id: SecureRandom.uuid,
      state: GoodJob::ConcurrencyClaim::GRANTED
    )
  end

  describe GoodJob::ActiveJobExtensions::Concurrency::ConcurrencyGroup do
    it "converges the canonical key and lists every representation and claim key" do
      group = described_class.new(canonical: "BR-A", members: %w[branch:NEW-1 branch:OLD-1])

      expect(group.claim_key).to eq "identity:BR-A"
      expect(group.lock_key).to eq group.claim_key
      expect(group.members).to eq %w[branch:NEW-1 branch:OLD-1]
      expect(group.claim_keys).to contain_exactly(
        "identity:BR-A",
        "key:branch:NEW-1", "label:branch:NEW-1",
        "key:branch:OLD-1", "label:branch:OLD-1"
      )
      expect(group.legacy_claim_keys).not_to include("identity:BR-A")
    end

    it "scopes jobs by both the legacy concurrency_key column and the labels array" do
      group = described_class.new(canonical: "BR-A", members: %w[branch:NEW-1 branch:OLD-1])
      sql = group.scope.to_sql

      expect(sql).to include("good_jobs")
      expect(sql).to include("concurrency_key")
      expect(sql).to include("labels")
    end
  end

  describe ".good_job_concurrency_rule identity options" do
    it "stores the identity and aliases resolvers" do
      stub_identity_job
      rule = BranchIdentityJob.good_job_concurrency_rules.first

      expect(rule).to be_a(GoodJob::ActiveJobExtensions::Concurrency::Rule)
      expect(rule.identity).to be_a(Proc)
      expect(rule.aliases).to be_a(Proc)

      job = BranchIdentityJob.new(code: "BR-A", old_id: "OLD-1", new_id: "NEW-1")
      group = rule.send(:resolve_group, job, "branch:NEW-1")
      expect(group.claim_key).to eq "identity:branch-code:BR-A"
      expect(group.members).to contain_exactly("branch:NEW-1", "branch:OLD-1")
    end

    it "returns no group when identity is absent so existing behavior is unchanged" do
      stub_const "PlainLabelJob", (Class.new(ActiveJob::Base) do
        include GoodJob::ActiveJobExtensions::Concurrency
        good_job_concurrency_rule(perform_limit: 1, label: "shared")
        def perform; end
      end)
      rule = PlainLabelJob.good_job_concurrency_rules.first

      expect(rule.send(:resolve_group, PlainLabelJob.new, "shared")).to be_nil
    end
  end

  describe "perform-time quota merging" do
    before { stub_identity_job }

    let(:rule) { BranchIdentityJob.good_job_concurrency_rules.first }
    let(:branch_args) { { code: "BR-A", old_id: "OLD-1", new_id: "NEW-1" } }

    it "counts an already-granted old-format claim against the new-format quota and converges its key" do
      legacy_holder = create_good_job!(labels: ["branch:OLD-1"])
      grant_claim!(key: "label:branch:OLD-1", job_id: legacy_holder.id)

      new_job = BranchIdentityJob.perform_later(**branch_args)
      GoodJob::Job.find_by(active_job_id: new_job.job_id).update!(performed_at: Time.current)

      expect(rule.evaluate(new_job, :perform)).to be_nil

      converged = GoodJob::ConcurrencyClaim.find_by(job_id: legacy_holder.id)
      expect(converged.key).to eq "identity:branch-code:BR-A"
      expect(GoodJob::ConcurrencyClaim.where(key: "label:branch:OLD-1")).to be_empty

      new_claim = GoodJob::ConcurrencyClaim.find_by(job_id: new_job.job_id)
      expect(new_claim.key).to eq "identity:branch-code:BR-A"
      expect(new_claim.state).to eq GoodJob::ConcurrencyClaim::GRANTED
    end

    it "limits the combined active count of both identifier formats to the agreed limit" do
      legacy_holder = create_good_job!(labels: ["branch:OLD-1"])
      grant_claim!(key: "label:branch:OLD-1", job_id: legacy_holder.id)

      first_new = BranchIdentityJob.perform_later(**branch_args)
      GoodJob::Job.find_by(active_job_id: first_new.job_id).update!(performed_at: Time.current)
      expect(rule.evaluate(first_new, :perform)).to be_nil

      second_new = BranchIdentityJob.perform_later(**branch_args)
      GoodJob::Job.find_by(active_job_id: second_new.job_id).update!(performed_at: Time.current)
      expect(rule.evaluate(second_new, :perform)).to eq :limit

      waiting = GoodJob::ConcurrencyClaim.find_by(job_id: second_new.job_id)
      expect(waiting.key).to eq "identity:branch-code:BR-A"
      expect(waiting.state).to eq GoodJob::ConcurrencyClaim::WAITING

      granted_active = GoodJob::ConcurrencyClaim.granted.where(key: "identity:branch-code:BR-A").count
      expect(granted_active).to eq 2
    end

    it "keeps a same-named but distinct branch on its own quota" do
      legacy_holder = create_good_job!(labels: ["branch:OLD-1"])
      grant_claim!(key: "label:branch:OLD-1", job_id: legacy_holder.id)

      first_new = BranchIdentityJob.perform_later(**branch_args)
      GoodJob::Job.find_by(active_job_id: first_new.job_id).update!(performed_at: Time.current)
      rule.evaluate(first_new, :perform)

      second_new = BranchIdentityJob.perform_later(**branch_args)
      GoodJob::Job.find_by(active_job_id: second_new.job_id).update!(performed_at: Time.current)
      expect(rule.evaluate(second_new, :perform)).to eq :limit

      # Another branch that happens to share the display name but has a different
      # stable code and identifier formats must not share the saturated quota.
      other_branch = BranchIdentityJob.perform_later(code: "BR-C", old_id: "OLD-9", new_id: "NEW-9")
      GoodJob::Job.find_by(active_job_id: other_branch.job_id).update!(performed_at: Time.current)

      expect(rule.evaluate(other_branch, :perform)).to be_nil
      other_claim = GoodJob::ConcurrencyClaim.find_by(job_id: other_branch.job_id)
      expect(other_claim.key).to eq "identity:branch-code:BR-C"
      expect(other_claim.state).to eq GoodJob::ConcurrencyClaim::GRANTED
    end

    it "promotes a waiting new-format job when the converged legacy holder releases" do
      legacy_holder = create_good_job!(labels: ["branch:OLD-1"])
      grant_claim!(key: "label:branch:OLD-1", job_id: legacy_holder.id)

      new_job = BranchIdentityJob.perform_later(**branch_args)
      expect(rule.evaluate(new_job, :perform)).to be_nil

      waiter = BranchIdentityJob.perform_later(**branch_args)
      waiter_row = GoodJob::Job.find_by(active_job_id: waiter.job_id)
      expect(rule.evaluate(waiter, :perform)).to eq :limit
      expect(GoodJob::ConcurrencyClaim.find_by(job_id: waiter.job_id).state).to eq GoodJob::ConcurrencyClaim::WAITING

      # The first new-job check converged the legacy grant onto the canonical key.
      expect(GoodJob::ConcurrencyClaim.find_by(job_id: legacy_holder.id).key).to eq "identity:branch-code:BR-A"

      # The legacy holder finishes and releases its converged canonical grant.
      GoodJob::ConcurrencyClaim.release_job(legacy_holder.id)

      promoted = GoodJob::ConcurrencyClaim.find_by(job_id: waiter.job_id)
      expect(promoted.state).to eq GoodJob::ConcurrencyClaim::PROMOTED
      expect(waiter_row.reload.scheduled_at).to be <= Time.current
    end
  end
end
