# frozen_string_literal: true

require 'spec_helper'

# Reference implementation for docs/rfc/batch_association_changes.md.
# It stays in the spec suite so the design can be executed and reviewed.
module BatchAssociationDesign
  class User < ActiveRecord::Base
    self.table_name = 'batch_association_design_users'
    has_many :projects, class_name: 'BatchAssociationDesign::Project', foreign_key: :owner_id
  end

  class Project < ActiveRecord::Base
    self.table_name = 'batch_association_design_projects'
    belongs_to :owner, class_name: 'BatchAssociationDesign::User'
    has_many :tasks, class_name: 'BatchAssociationDesign::Task', foreign_key: :project_id
  end

  class Task < ActiveRecord::Base
    self.table_name = 'batch_association_design_tasks'
    belongs_to :project, class_name: 'BatchAssociationDesign::Project'

    validate :locked_task_cannot_move

    private

    def locked_task_cannot_move
      errors.add(:project_id, 'locked task cannot move') if locked? && project_id_changed?
    end
  end

  class Ability
    include CanCan::Ability

    def initialize(user)
      can :read, Task, project: { owner_id: user.id }
      can :move, Task, [:project_id], project: { owner_id: user.id }
      can :accept_task, Project, owner_id: user.id, active: true
    end
  end

  class Denied < StandardError; end
  class Stale < StandardError; end
  class Invalid < StandardError; end
  class InvalidInput < StandardError; end

  # A prepared batch is the evidence bridge between the list and the commit.
  # It carries the exact ids and versions that were checked; it does not carry
  # the records, and it is not a grant of permission.
  class Plan
    attr_reader :task_ids, :target_id, :versions

    def initialize(task_ids:, target_id:, versions:)
      @task_ids = task_ids
      @target_id = target_id
      @versions = versions
    end

    def apply!(ability:)
      MoveTasks.new(
        ability: ability,
        task_ids: task_ids,
        target_id: target_id,
        expected_versions: versions
      ).apply!
    end
  end

  # Application-level prototype. CanCanCan supplies the decisions; the service
  # supplies the transaction, locking, set equality and the public error mapping.
  class MoveTasks
    def initialize(ability:, task_ids:, target_id:, expected_versions: nil)
      @ability = ability
      @task_ids = task_ids.map(&:to_i)
      @target_id = target_id
      @expected_versions = expected_versions
    end

    def prepare
      with_error_mapping do
        Task.transaction do
          records = lock_and_authorize!
          Plan.new(
            task_ids: records.map(&:id),
            target_id: @target_id,
            versions: records.to_h { |record| [record.id, record.lock_version] }
          )
        end
      end
    end

    def apply!
      raise ArgumentError, 'apply! requires a prepared plan' if @expected_versions.nil?

      with_error_mapping do
        Task.transaction do
          records = lock_and_authorize!
          records.each { |task| task.update!(project: @locked_target) }
          records.size
        end
      end
    end

    private

    # The target is a separate authorization decision. It is locked before the
    # tasks, and the tasks are locked in primary-key order. This service cannot
    # prove a global ordering with other writers; a production review must do so.
    def lock_and_authorize!
      ids = @task_ids.uniq.sort
      raise InvalidInput, 'invalid batch' unless ids.any? && ids.size == @task_ids.size

      lock_and_authorize_target!

      records = Task.where(id: ids).order(:id).lock.to_a
      raise Denied, 'batch not permitted' unless records.map(&:id) == ids

      # Authorization comes before the version check: a record that left the
      # scope is "not permitted", not "changed". The version check then catches
      # changes that stay inside the scope, with the same per-record outcome.
      records.each do |task|
        @ability.authorize!(:move, task)
        @ability.authorize!(:move, task, :project_id)
      end
      check_expected_versions!(records)
      records
    end

    def lock_and_authorize_target!
      @locked_target = Project.lock.find(@target_id)
      @ability.authorize!(:accept_task, @locked_target)
    end

    def check_expected_versions!(records)
      return if @expected_versions.nil?

      expected = @expected_versions.transform_keys(&:to_i)
      current = records.to_h { |record| [record.id, record.lock_version] }
      raise Stale, 'batch changed' unless current == expected
    end

    def with_error_mapping
      yield
    rescue CanCan::AccessDenied, ActiveRecord::RecordNotFound
      # The same response for "not allowed" and "not there": the caller cannot
      # use this endpoint to discover records outside its scope.
      raise Denied, 'batch not permitted'
    rescue InvalidInput
      raise
    rescue ActiveRecord::StaleObjectError
      raise Stale, 'batch changed'
    rescue ActiveRecord::RecordInvalid
      raise Invalid, 'batch rejected'
    end
  end
end

RSpec.describe 'batch association change authorization design' do
  before(:each) do
    connect_db
    ActiveRecord::Migration.verbose = false
    ActiveRecord::Schema.define do
      create_table(:batch_association_design_users) { |t| t.string :name }

      create_table(:batch_association_design_projects) do |t|
        t.string :name
        t.integer :owner_id
        t.boolean :active, default: true, null: false
      end

      create_table(:batch_association_design_tasks) do |t|
        t.integer :project_id
        t.string :title
        t.string :status, default: 'open', null: false
        t.boolean :locked, default: false, null: false
        t.integer :lock_version, default: 0, null: false
      end
    end

    @actor = BatchAssociationDesign::User.create!(name: 'actor')
    @other = BatchAssociationDesign::User.create!(name: 'other')
    @source = BatchAssociationDesign::Project.create!(name: 'source', owner: @actor)
    @sibling = BatchAssociationDesign::Project.create!(name: 'sibling', owner: @actor)
    @target = BatchAssociationDesign::Project.create!(name: 'target', owner: @actor)
    @foreign = BatchAssociationDesign::Project.create!(name: 'foreign', owner: @other)
    @task1 = BatchAssociationDesign::Task.create!(project: @source, title: 'one')
    @task2 = BatchAssociationDesign::Task.create!(project: @source, title: 'two')
    @ability = BatchAssociationDesign::Ability.new(@actor)
    @ids = [@task1.id, @task2.id]
  end

  def snapshot
    BatchAssociationDesign::Task.order(:id).pluck(:id, :project_id, :status, :locked, :lock_version)
  end

  def mover(target: @target, expected_versions: nil)
    BatchAssociationDesign::MoveTasks.new(
      ability: @ability, task_ids: @ids, target_id: target.id, expected_versions: expected_versions
    )
  end

  def scope_ids
    BatchAssociationDesign::Task.accessible_by(@ability, :move).order(:id).pluck(:id)
  end

  it 'treats the list scope as a filter, not as an all-of batch decision' do
    expect(scope_ids).to eq(@ids)
    # Every one of these is true or misleading, and none of them is batch evidence.
    expect(@ability.can?(:move, BatchAssociationDesign::Task)).to be(true)
    expect(@ability.can?(:move, any: [@task1, @task2])).to be(true)
    expect(@ability.permitted_attributes(:move, @task1)).to eq([:project_id])
    expect(@ability.can?(:move, @task1, :project_id)).to be(true)
    expect(@ability.can?(:move, @task1, :title)).to be(false)
  end

  it 'passes the any-of check with one allowed and one forbidden record' do
    foreign_task = BatchAssociationDesign::Task.create!(project: @foreign, title: 'foreign')

    expect(@ability.can?(:move, any: [@task1, foreign_task])).to be(true)
    expect(@ability.can?(:move, any: [foreign_task])).to be(false)
  end

  it 'passes a class-level authorize! although not every record is allowed' do
    foreign = BatchAssociationDesign::Task.create!(project: @foreign, title: 'foreign')

    expect(@ability.authorize!(:move, BatchAssociationDesign::Task)).to eq(BatchAssociationDesign::Task)
    expect(@ability.can?(:move, foreign)).to be(false)
  end

  it 'passes a class-level authorize! even when the actor has no record in scope' do
    outsider = BatchAssociationDesign::User.create!(name: 'outsider')
    ability = BatchAssociationDesign::Ability.new(outsider)

    expect(BatchAssociationDesign::Task.accessible_by(ability, :move)).to be_empty
    expect(ability.can?(:move, BatchAssociationDesign::Task)).to be(true)
    expect(ability.authorize!(:move, BatchAssociationDesign::Task)).to eq(BatchAssociationDesign::Task)
    expect { ability.authorize!(:move, @task1) }.to raise_error(CanCan::AccessDenied)
  end

  it 'rejects empty and duplicate batches before touching the store' do
    before = snapshot

    expect { BatchAssociationDesign::MoveTasks.new(ability: @ability, task_ids: [], target_id: @target.id).prepare }
      .to raise_error(BatchAssociationDesign::InvalidInput, 'invalid batch')
    duplicate = BatchAssociationDesign::MoveTasks.new(
      ability: @ability, task_ids: [@ids.first] * 2, target_id: @target.id
    )
    expect { duplicate.prepare }.to raise_error(BatchAssociationDesign::InvalidInput, 'invalid batch')
    expect(snapshot).to eq(before)
  end

  it 'prepares two locked records without writing them' do
    before = snapshot
    plan = mover.prepare

    expect(plan.task_ids).to eq(@ids)
    expect(plan.versions).to eq(@task1.id => 0, @task2.id => 0)
    expect(snapshot).to eq(before)
  end

  it 'applies both records in one transaction' do
    plan = mover.prepare

    expect(plan.apply!(ability: @ability)).to eq(2)
    expect(BatchAssociationDesign::Task.order(:id).pluck(:project_id)).to eq([@target.id, @target.id])
  end

  it 'rejects the plan when an association changed but the record is still allowed' do
    plan = mover.prepare
    @task2.update!(project: @sibling)
    expected = [[@task1.id, @source.id, 'open', false, 0], [@task2.id, @sibling.id, 'open', false, 1]]

    expect { plan.apply!(ability: @ability) }
      .to raise_error(BatchAssociationDesign::Stale, 'batch changed')
    expect(snapshot).to eq(expected)
  end

  it 'rejects the plan when one record left the visible scope' do
    plan = mover.prepare
    @task2.update!(project: @foreign)
    expected = [[@task1.id, @source.id, 'open', false, 0], [@task2.id, @foreign.id, 'open', false, 1]]

    expect { plan.apply!(ability: @ability) }
      .to raise_error(BatchAssociationDesign::Denied, 'batch not permitted')
    expect(snapshot).to eq(expected)
  end

  it 'rejects the plan when the target is no longer acceptable' do
    plan = mover.prepare
    @target.update!(active: false)

    expect { plan.apply!(ability: @ability) }
      .to raise_error(BatchAssociationDesign::Denied, 'batch not permitted')
  end

  it 'rejects a target outside the actor scope' do
    before = snapshot

    expect { mover(target: @foreign).prepare }
      .to raise_error(BatchAssociationDesign::Denied, 'batch not permitted')
    expect(snapshot).to eq(before)
  end

  it 'rejects a batch containing an id that no longer exists' do
    plan = mover.prepare
    @task2.destroy!

    expect { plan.apply!(ability: @ability) }
      .to raise_error(BatchAssociationDesign::Denied, 'batch not permitted')
    expect(BatchAssociationDesign::Task.order(:id).pluck(:id)).to eq([@task1.id])
  end

  it 'rolls back the first write when the second record fails validation' do
    plan = mover.prepare
    # update_columns changes the record without bumping lock_version, so the
    # version check still passes and the write phase is what rejects the batch.
    @task2.update_columns(locked: true)
    before = snapshot

    expect { plan.apply!(ability: @ability) }
      .to raise_error(BatchAssociationDesign::Invalid, 'batch rejected')
    expect(snapshot).to eq(before)
  end

  it 'cannot use accessible_by as the submit-time evidence for a raw SQL rule' do
    ability = Class.new do
      include CanCan::Ability

      def initialize
        can :move, BatchAssociationDesign::Task, ['1=1']
      end
    end.new

    expect(BatchAssociationDesign::Task.accessible_by(ability, :move).count).to eq(2)
    expect { ability.can?(:move, @task1) }.to raise_error(CanCan::Error, /raw sql/)
  end

  it 'cannot use accessible_by as the submit-time evidence for a block-only rule' do
    ability = Class.new do
      include CanCan::Ability

      def initialize
        can :move, BatchAssociationDesign::Task do |_task|
          true
        end
      end
    end.new

    expect { BatchAssociationDesign::Task.accessible_by(ability, :move).to_a }
      .to raise_error(CanCan::Error, /block/)
  end
end
