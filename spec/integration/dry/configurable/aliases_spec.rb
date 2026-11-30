# frozen_string_literal: true

RSpec.describe Dry::Configurable, "setting aliases and renames" do
  # A shared parent, a child that migrated a nested group, and two instances.
  # The migration is declared only on the child, so the parent keeps the old
  # name and its own values.
  let(:parent) do
    Class.new do
      extend Dry::Configurable

      setting :db do
        setting :port, default: 5432, constructor: ->(value) { Integer(value) }
        setting :host, default: "localhost"
      end
    end
  end

  let(:child) do
    Class.new(parent) do
      rename_setting :db, :port, :listen_port
      setting :db do
        setting :timeout, default: 30
      end
    end
  end

  describe "a migrated nested group" do
    it "reads and writes through either name, storing under the canonical name only" do
      child.config.db.port = "6000"
      expect(child.config.db.listen_port).to eq 6000

      child.config.db.listen_port = "7000"
      expect(child.config.db.port).to eq 7000

      expect(child.config.db.to_h).to eq(listen_port: 7000, host: "localhost", timeout: 30)
      expect(child.config.db._settings.keys).to eq(%i[listen_port host timeout])
    end

    it "applies the same constructor to both names" do
      calls = 0
      counter = ->(value) { calls += 1; Integer(value) }

      klass = Class.new do
        extend Dry::Configurable
        setting :db do
          setting :port, default: 5432, constructor: counter
        end
      end
      klass.config.db.port = "1"
      expect(calls).to eq 1

      klass.config.db.update(port: "2")
      expect(calls).to eq 2
    end

    it "does not change the parent's setting or values" do
      child.config.db.port = "6000"

      expect(parent.config.db.port).to eq 5432
      expect(parent.config.db.to_h).to include(port: 5432)
      expect(parent.settings[:db].children.keys).to eq(%i[port host])
      expect(parent.settings[:db].children[:port].aliases).to be_empty
    end

    it "exports only the canonical key" do
      child.config.db.port = "6000"

      expect(child.config.to_h).to eq(
        db: {listen_port: 6000, host: "localhost", timeout: 30}
      )
      expect(child.config.to_h.values.first.keys).not_to include(:port)
    end
  end

  describe "different activation across the class hierarchy" do
    it "lets a parent declare the alias while a child adds more" do
      alias_parent = Class.new do
        extend Dry::Configurable
        setting :db do
          setting :port, default: 5432
        end
      end
      alias_parent.alias_setting :legacy_port, :port

      alias_child = Class.new(alias_parent)

      alias_child.config.db.legacy_port = "6543"

      expect(alias_child.config.db.port).to eq "6543"
      expect(alias_child.config.db.legacy_port).to eq "6543"

      # The child has its own values; the parent keeps its default.
      expect(alias_parent.config.db.port).to eq 5432
      expect(alias_parent.config.db.legacy_port).to eq 5432
    end

    it "keeps the alias reference to the same setting object, not a copy" do
      klass = Class.new do
        extend Dry::Configurable
        setting :db do
          setting :port, default: 5432, aliases: [:p]
        end
      end

      expect(klass.config.db._settings[:port]).to equal(klass.config.db._settings[:p])
      expect(klass.config.db._settings[:p]).to equal(klass.settings[:db].children[:port])
    end
  end

  describe "direct writing" do
    it "accepts the old name on a nested config" do
      child.config.db[:port] = "6100"

      expect(child.config.db.listen_port).to eq 6100
      expect(child.config.db[:listen_port]).to eq 6100
    end

    it "accepts the old name via method_missing" do
      child.config.db.port = "6200"

      expect(child.config.db.listen_port).to eq 6200
    end
  end

  describe "batch configuration" do
    it "accepts a hash written with either name" do
      child.config.update(db: {port: "6100"})

      expect(child.config.db.listen_port).to eq 6100
    end

    it "accepts a hash written with the canonical name" do
      child.config.update(db: {listen_port: "6200"})

      expect(child.config.db.port).to eq 6200
    end

    it "rejects an input that supplies both names with conflicting values" do
      expect {
        child.config.update(db: {port: "1", listen_port: "2"})
      }.to raise_error(ArgumentError, /conflicting values for listen_port/)

      expect {
        child.config.update(db: {listen_port: "2", port: "1"})
      }.to raise_error(ArgumentError, /conflicting values for listen_port/)

      expect(child.config.db.listen_port).to eq 5432
    end

    it "accepts an input that supplies both names with equal values" do
      child.config.update(db: {port: "6000", listen_port: "6000"})

      expect(child.config.db.listen_port).to eq 6000
    end

    it "leaves the config untouched when a nested conflict occurs" do
      child.config.update(db: {host: "example.com"})

      expect {
        child.config.update(db: {host: "other.com", port: "1", listen_port: "2"})
      }.to raise_error(ArgumentError)

      expect(child.config.db.host).to eq "example.com"
    end
  end

  describe "declarative rename" do
    it "takes over an inherited setting declared with renamed_from" do
      base = Class.new do
        extend Dry::Configurable
        setting :db do
          setting :port, default: 5432, constructor: ->(value) { Integer(value) }
        end
      end
      base.config.db.port = "1111"

      migrated = Class.new(base) do
        setting :db do
          setting :listen_port,
            default: 5432,
            renamed_from: :port,
            constructor: ->(value) { Integer(value) }
        end
      end

      expect(base.settings[:db].children.keys).to eq([:port])
      expect(migrated.settings[:db].children.keys).to eq([:listen_port])
      expect(base.config.db.to_h).to eq(port: 1111)
      expect(migrated.config.db.to_h).to eq(listen_port: 1111)
      expect(migrated.config.db.port).to eq 1111
    end
  end

  describe "inherited defaults" do
    let(:included_component) do
      Class.new do
        include Dry::Configurable

        setting :db do
          setting :port, default: 5432, aliases: [:listen_port]
        end
      end
    end

    it "uses the migrated default when a new instance is created from the child" do
      instance = included_component.new

      expect(instance.config.db.listen_port).to eq 5432
    end

    it "keeps two instances independent" do
      first = included_component.new
      second = included_component.new

      first.config.db.listen_port = "7000"

      expect(first.config.db.listen_port).to eq "7000"
      expect(second.config.db.listen_port).to eq 5432
    end
  end

  describe "upgrading an old config" do
    it "carries a previously stored value from the old file into the new name" do
      old = parent.config
      old.db.port = "5500"

      upgraded = child.config.dup_for_settings(child.settings)

      expect(upgraded.db.port).to eq 5500
      expect(upgraded.db.listen_port).to eq 5500
      expect(upgraded.to_h).to include(db: include(listen_port: 5500))
    end
  end

  describe "conversion failure" do
    it "does not mark a failed assignment and keeps the previous value" do
      child.config.db.listen_port = "6000"

      expect {
        child.config.db.port = "not-a-number"
      }.to raise_error(ArgumentError)

      expect(child.config.db.listen_port).to eq 6000
    end

    it "does not leave a partially applied batch after a conversion failure" do
      child.config.update(db: {host: "example.com"})

      expect {
        child.config.update(db: {host: "other.com", listen_port: "boom"})
      }.to raise_error(ArgumentError)

      expect(child.config.db.host).to eq "example.com"
      expect(child.config.db.listen_port).to eq 5432
    end

    it "runs conversion once per accepted value" do
      calls = 0
      counting_child = Class.new(parent) do
        rename_setting :db, :port, :listen_port
        setting :db do
          setting :listen_port, default: 5432, constructor: ->(value) { calls += 1; Integer(value) }
        end
      end

      counting_child.config.db.port = "6000"
      expect(calls).to eq 1

      expect(counting_child.config.db.listen_port).to eq 6000
      expect(calls).to eq 1
    end
  end

  describe "declaration validation" do
    it "rejects an alias with the same name as the setting" do
      expect {
        Class.new do
          extend Dry::Configurable
          setting :db, aliases: [:db]
        end
      }.to raise_error(ArgumentError, /cannot be an alias of itself/)
    end

    it "rejects duplicate alias names" do
      expect {
        Class.new do
          extend Dry::Configurable
          setting :db, aliases: %i[legacy legacy]
        end
      }.to raise_error(ArgumentError, /duplicate alias/)
    end

    it "rejects an alias that is already a setting name" do
      expect {
        Class.new do
          extend Dry::Configurable
          setting :db
          setting :pool, aliases: [:db]
        end
      }.to raise_error(ArgumentError, /already a setting name/)
    end
  end
end
