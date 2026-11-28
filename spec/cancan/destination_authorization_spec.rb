# frozen_string_literal: true

require 'spec_helper'
require 'action_controller'
require 'action_dispatch'

# The destination verification is a controller concern: it runs the action and checks the saved record.
# These examples use a real ActionController with the in-memory SQLite database of the suite.
RSpec.describe 'authorize_destination' do
  class DestinationAbility
    include CanCan::Ability

    def initialize(_user)
      can :read, Region, approved: true
      can :create, ImportedRow, owner: { approved: true }
      can :update, ImportedRow, owner: { approved: true }
      can :create, Note
    end
  end

  class ApplicationController < ActionController::Base
    rescue_from CanCan::AccessDenied do |exception|
      render json: { error: 'access_denied', reason: exception.message }, status: :forbidden
    end

    rescue_from CanCan::DestinationDenied do |exception|
      render json: {
        error: 'destination_denied',
        reason: exception.reason,
        destination: exception.destination&.name,
        association: exception.association.to_s
      }, status: :forbidden
    end

    def current_ability
      @current_ability ||= DestinationAbility.new(nil)
    end

    def imported_row_params
      params.require(:imported_row).permit(:name)
    end
  end

  class ImportedRowsController < ApplicationController
    load_and_authorize_resource :region
    load_and_authorize_resource :imported_row, through: :region, authorize_destination: true

    def create
      @imported_row.destination = Region.find_by!(name: params[:destination])
      @imported_row.save!
      render json: { id: @imported_row.id, owner: @imported_row.owner.name }, status: :created
    end

    def update
      @imported_row.destination = Region.find_by!(name: params[:destination])
      @imported_row.update!(imported_row_params)
      render json: { id: @imported_row.id, owner: @imported_row.owner.name }, status: :ok
    end
  end

  class NotesController < ApplicationController
    load_and_authorize_resource :note, authorize_destination: true

    def create
      @note.save!
      render json: { id: @note.id }, status: :created
    end

    def note_params
      params.require(:note).permit(:body)
    end
  end

  before :each do
    connect_db
    ActiveRecord::Migration.verbose = false
    ActiveRecord::Schema.define do
      create_table(:regions) do |t|
        t.string :name
        t.boolean :approved, default: false
      end

      create_table(:imported_rows) do |t|
        t.string :name
        t.references :owner, polymorphic: true
      end

      create_table(:notes) do |t|
        t.string :body
      end
    end

    class Region < ActiveRecord::Base
      has_many :imported_rows, as: :owner
    end

    class ImportedRow < ActiveRecord::Base
      belongs_to :owner, polymorphic: true
      attr_accessor :destination

      # The callback decides the real polymorphic owner while the record is saved.
      before_save { self.owner = destination if destination }
    end

    class Note < ActiveRecord::Base
    end
  end

  let(:approved_region) { Region.create!(name: 'approved', approved: true) }
  let(:restricted_region) { Region.create!(name: 'restricted', approved: false) }

  describe 'two imports through the same parent' do
    it 'delivers the record to the destination named by the callback when it is allowed' do
      response = post_import(ImportedRowsController, approved_region, approved_region)

      expect(response.status).to eq(201)
      expect(JSON.parse(response.body)).to include('id' => kind_of(Integer), 'owner' => 'approved')
      expect(ImportedRow.count).to eq(1)
      expect(ImportedRow.last.owner).to eq(approved_region)
      expect(approved_region.reload.imported_rows.map(&:name)).to eq(['row'])
    end

    it 'delivers the record to another allowed destination and moves it between associations' do
      other_approved_region = Region.create!(name: 'other approved', approved: true)

      response = post_import(ImportedRowsController, approved_region, other_approved_region)

      expect(response.status).to eq(201)
      expect(JSON.parse(response.body)).to include('owner' => 'other approved')
      expect(ImportedRow.last.owner).to eq(other_approved_region)
      expect(approved_region.reload.imported_rows).to be_empty
      expect(other_approved_region.reload.imported_rows.map(&:name)).to eq(['row'])
    end

    it 'rejects the record, rolls the save back and keeps the association clean when the callback moves it' do
      response = post_import(ImportedRowsController, approved_region, restricted_region)

      expect(response.status).to eq(403)
      expect(JSON.parse(response.body)).to include(
        'error' => 'destination_denied', 'destination' => 'restricted', 'association' => 'owner'
      )
      expect(JSON.parse(response.body)['reason']).to eq('Not authorized to create this imported row')
      expect(ImportedRow.count).to eq(0)
      expect(approved_region.reload.imported_rows).to be_empty
      expect(restricted_region.reload.imported_rows).to be_empty
    end

    it 'still accepts an import that does not use a polymorphic destination' do
      response = dispatch(
        NotesController, 'create', '/notes',
        controller: 'notes', note: { body: 'note' }
      )

      expect(response.status).to eq(201)
      expect(Note.count).to eq(1)
    end
  end

  describe 'with the update action' do
    let(:imported_row) { ImportedRow.create!(name: 'existing', owner: approved_region) }

    it 'rejects the update when the callback moves the record to a restricted owner' do
      response = patch_import(imported_row, restricted_region)

      expect(response.status).to eq(403)
      expect(JSON.parse(response.body)).to include('error' => 'destination_denied', 'destination' => 'restricted')
      expect(ImportedRow.find(imported_row.id).owner).to eq(approved_region)
      expect(imported_row.reload.owner).to eq(approved_region)
    end

    it 'accepts the update when the record stays in an allowed destination' do
      response = patch_import(imported_row, approved_region)

      expect(response.status).to eq(200)
      expect(ImportedRow.find(imported_row.id).owner).to eq(approved_region)
    end
  end

  def post_import(controller_class, region, destination)
    dispatch(
      controller_class, 'create', "/regions/#{region.id}/imported_rows",
      controller: 'imported_rows', region_id: region.id, destination: destination.name,
      imported_row: { name: 'row' }
    )
  end

  def patch_import(row, destination)
    dispatch(
      ImportedRowsController, 'update', "/regions/#{row.owner.id}/imported_rows/#{row.id}",
      controller: 'imported_rows', region_id: row.owner.id, id: row.id, destination: destination.name,
      imported_row: { name: 'moved' }
    )
  end

  def dispatch(controller_class, action, path, **params)
    env = Rack::MockRequest.env_for(path, method: 'POST', params: params.merge(action: action))
    controller = controller_class.new
    controller.set_request!(ActionDispatch::Request.new(env))
    controller.set_response!(ActionDispatch::Response.new)
    controller.send(:process_action, action)
    controller.response
  end
end
