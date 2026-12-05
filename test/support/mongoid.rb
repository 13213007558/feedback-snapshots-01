Mongoid.logger = $logger
Mongo::Logger.logger = $logger if defined?(Mongo::Logger)

Mongoid.configure do |config|
  config.connect_to "blind_index_test"
end

class User
  include Mongoid::Document

  field :email_ciphertext, type: String
  field :email_bidx, type: String
  field :email_ci_bidx, type: String
  field :email_binary_bidx, type: String
  field :first_name, type: String
  field :last_name, type: String
  field :initials, type: String # Mongoid doesn't have virtual attributes
  field :initials_bidx, type: String
  field :phone_ciphertext, type: String
  field :phone_bidx, type: String
  field :city_ciphertext, type: String
  field :city_bidx_v2, type: String
  field :city_bidx_v3, type: String
  field :region_ciphertext, type: String
  field :region_bidx, type: String

  has_encrypted :email, :phone, :city, :region

  index({email_bidx: 1}, {unique: true, partial_filter_expression: {email_bidx: {"$type" => "string"}}})
  index({email_ci_bidx: 1}, {unique: true, partial_filter_expression: {email_ci_bidx: {"$type" => "string"}}})
end

User.create_indexes

class MigrationUser
  include Mongoid::Document

  field :email, type: String
  field :email_bidx, type: String

  blind_index :email, expression: ->(v) { v.presence }
  validates :email, uniqueness: {allow_blank: true}

  class InterruptSave < StandardError; end

  class << self
    attr_accessor :compute_calls, :interrupt_id
  end

  alias_method :compute_email_bidx_without_spy, :compute_email_bidx

  def compute_email_bidx
    result = compute_email_bidx_without_spy
    self.class.compute_calls << {id: id, source: read_attribute(:email), bidx: result}
    result
  end

  def save!(*args, **kwargs)
    raise InterruptSave if self.class.interrupt_id && self.class.interrupt_id == id
    super
  end
end

class Group
  include Mongoid::Document
end
