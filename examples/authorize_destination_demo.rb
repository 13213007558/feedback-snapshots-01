# frozen_string_literal: true

# Demonstration of the +authorize_destination+ option of load_and_authorize_resource.
#
# Two imports are delivered to the same, authorized parent. Only the second one has a model callback
# that moves its polymorphic owner to a restricted destination while it is saved. The first import
# succeeds; the second is denied, rolled back, and the failure is reported through the controller.
#
# Run from the repository root:
#
#   sh .feedback/ruby-env.sh ruby examples/authorize_destination_demo.rb
#
$LOAD_PATH.unshift File.expand_path('../lib', __dir__)

require 'active_record'
require 'action_controller'
require 'action_dispatch'
require 'cancan'

ActiveRecord::Base.establish_connection(adapter: 'sqlite3', database: ':memory:')
ActiveRecord::Migration.verbose = false
ActiveRecord::Schema.define do
  create_table(:regions) { |t| t.string :name; t.boolean :approved, default: false }
  create_table(:imported_rows) { |t| t.string :name; t.string :owner_type; t.integer :owner_id }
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

class Ability
  include CanCan::Ability

  def initialize(_user)
    can :read, Region, approved: true
    can :create, ImportedRow, owner: { approved: true }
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
    @current_ability ||= Ability.new(nil)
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
end

def post_import(region, name:, destination:)
  env = Rack::MockRequest.env_for(
    "/regions/#{region.id}/imported_rows", method: 'POST', params: {
      controller: 'imported_rows', action: 'create', region_id: region.id,
      imported_row: { name: name }, destination: destination
    }
  )
  controller = ImportedRowsController.new
  controller.set_request!(ActionDispatch::Request.new(env))
  controller.set_response!(ActionDispatch::Response.new)
  controller.send(:process_action, 'create')
  controller.response
end

def report(label, region, response)
  row = ImportedRow.find_by(name: label)
  puts "#{label}:"
  puts "  public response: #{response.status} #{response.body}"
  puts "  final row: #{row ? { id: row.id, name: row.name, owner: row.owner&.name } : 'none'}"
  puts "  parent association: #{region.reload.imported_rows.map(&:name).inspect}"
  puts
end

approved = Region.create!(name: 'approved', approved: true)
restricted = Region.create!(name: 'restricted', approved: false)

puts 'Same parent, two imports; only the second is reassigned by a callback:'
puts
report('first', approved, post_import(approved, name: 'first', destination: 'approved'))
report('second', approved, post_import(approved, name: 'second', destination: 'restricted'))

puts "rows in the database: #{ImportedRow.pluck(:name, :owner_type, :owner_id).inspect}"
