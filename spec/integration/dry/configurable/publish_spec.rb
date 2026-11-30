# frozen_string_literal: true

RSpec.describe Dry::Configurable, "batched publishing" do
  # A component with nested settings and a per-setting constructor
  let(:component_class) do
    Class.new do
      include Dry::Configurable

      setting :server do
        setting :address, default: "0.0.0.0", constructor: ->(v) { v.to_s }
        setting :port, default: 8080, constructor: ->(v) { Integer(v) }
      end

      setting :pool, default: 4, constructor: ->(v) { Integer(v) }

      # Whole-config cross constraint
      config_validator ->(config) {
        if config.server.port < 1024 && config.pool > 8
          raise Dry::Configurable::ValidationError, "privileged port cannot use a large pool"
        end
      }
    end
  end

  # An inherited component adding its own setting
  let(:subclass) do
    Class.new(component_class) do
      setting :feature, default: false
    end
  end

  let(:instance_a) { component_class.new }
  let(:instance_b) { component_class.new }

  describe "#publish" do
    it "applies a nested batch atomically and bumps the version" do
      expect(instance_a.__config_version__).to be(0)

      new_version =
        instance_a.publish(server: {address: "127.0.0.1", port: "9090"}, pool: "8")

      expect(new_version).to be(1)
      expect(instance_a.__config_version__).to be(1)
      expect(instance_a.config.server.address).to eql("127.0.0.1")
      expect(instance_a.config.server.port).to be(9090)
      expect(instance_a.config.pool).to be(8)
    end

    it "keeps other instances on the previous view" do
      instance_a.publish(pool: 8)

      expect(instance_b.config.pool).to be(4)
      expect(instance_b.__config_version__).to be(0)
    end

    it "still supports ordinary field-by-field writes" do
      instance_a.config.server.address = "10.0.0.1"
      instance_a.config.pool = 16

      expect(instance_a.config.server.address).to eql("10.0.0.1")
      expect(instance_a.config.pool).to be(16)
    end

    it "accepts a positional hash as well as keyword arguments" do
      instance_a.publish({pool: 6})
      expect(instance_a.config.pool).to be(6)

      instance_a.publish(pool: 7)
      expect(instance_a.config.pool).to be(7)
    end

    it "runs per-setting constructors while staging" do
      instance_a.publish(server: {port: "3000"}, pool: "12")

      expect(instance_a.config.server.port).to be(3000)
      expect(instance_a.config.pool).to be(12)
    end

    it "supports a block that mutates the detached working copy" do
      instance_a.candidate do |config|
        config.server.address = "block.example"
        config.pool = 3
      end.commit!

      expect(instance_a.config.server.address).to eql("block.example")
      expect(instance_a.config.pool).to be(3)
    end
  end

  describe "whole-config validation" do
    it "publishes when the cross-setting constraint is satisfied" do
      expect {
        instance_a.publish(server: {port: 9090}, pool: 16)
      }.to change { instance_a.__config_version__ }.from(0).to(1)
    end

    it "rejects the whole batch when validation fails, exposing no partial values" do
      snapshot = instance_a.config.dup

      expect {
        instance_a.publish(server: {port: 80}, pool: 32)
      }.to raise_error(Dry::Configurable::ValidationError, /privileged port/)

      # Version did not advance and the live view is fully unchanged
      expect(instance_a.__config_version__).to be(0)
      expect(instance_a.config).to eql(snapshot)
      expect(instance_a.config.server.port).to be(8080)
      expect(instance_a.config.pool).to be(4)
    end

    it "lets a per-call validator take precedence over the class validator" do
      override = ->(config) { raise Dry::Configurable::ValidationError, "no pool" if config.pool.zero? }

      expect { instance_a.publish({pool: 0}, validator: override) }
        .to raise_error(Dry::Configurable::ValidationError, "no pool")
    end
  end

  describe "stale candidates" do
    it "rejects the second candidate once the first one is published" do
      first = instance_b.candidate(pool: 10)
      second = instance_b.candidate(pool: 20)

      expect(first.base_version).to be(0)
      expect(second.base_version).to be(0)

      first.commit!
      expect(instance_b.config.pool).to be(10)
      expect(second).to be_stale

      expect { second.commit! }.to raise_error(
        Dry::Configurable::StaleCandidateError, /version 0.*version 1/
      )

      # The rejected candidate never wrote its value
      expect(instance_b.config.pool).to be(10)
      expect(instance_b.__config_version__).to be(1)
    end

    it "allows a fresh candidate built on the new version to be resubmitted" do
      instance_b.publish(pool: 10)

      resubmitted = instance_b.candidate(pool: 20)
      expect(resubmitted.base_version).to be(1)
      expect(resubmitted).not_to be_stale

      resubmitted.commit!

      expect(instance_b.config.pool).to be(20)
      expect(instance_b.__config_version__).to be(2)
    end
  end

  describe "failing conversions" do
    it "leaves the existing view, later readers and resubmission untouched" do
      # A reader that already captured the previous config object
      existing_view = instance_a.config

      expect {
        instance_a.candidate do |config|
          config.server.address = "10.0.0.1"   # converts fine, staged only on the copy
          config.pool = :not_a_number          # late constructor raises
        end
      }.to raise_error(TypeError, /can't convert Symbol into Integer/)

      # The already-captured view keeps consistent old values
      expect(existing_view.pool).to be(4)
      expect(existing_view.server.address).to eql("0.0.0.0")

      # A subsequent reader still sees the old view and the same object identity
      expect(instance_a.config).to equal(existing_view)
      expect(instance_a.config.pool).to be(4)
      expect(instance_a.__config_version__).to be(0)

      # Resubmitting a valid batch works; the failed attempt left no contamination
      instance_a.publish(server: {address: "10.0.0.1"}, pool: 16)
      expect(instance_a.config.server.address).to eql("10.0.0.1")
      expect(instance_a.config.pool).to be(16)
      expect(instance_a.__config_version__).to be(1)
    end
  end

  describe "reader snapshot isolation" do
    it "preserves an in-flight reader's old view across a later publish" do
      instance_b.publish(pool: 5)
      snapshot = instance_b.config

      instance_b.publish(pool: 99)

      expect(instance_b.config.pool).to be(99)
      expect(snapshot.pool).to be(5)
    end

    it "keeps a nested config reference stable across a later publish" do
      instance_b.publish(server: {address: "old.example"})
      nested_snapshot = instance_b.config.server

      instance_b.publish(server: {address: "new.example", port: 9000})

      expect(instance_b.config.server.address).to eql("new.example")
      expect(nested_snapshot.address).to eql("old.example")
      expect(nested_snapshot.port).to be(8080)
    end
  end

  describe "inheritance" do
    it "does not leak subclass updates into the parent or siblings" do
      child = subclass.new

      child.publish(pool: 2)
      child.config.feature = true

      expect(child.config.pool).to be(2)
      expect(child.config.feature).to be(true)

      expect(instance_a.config.pool).to be(4)
      expect(instance_a.config).not_to respond_to(:feature)
      expect(component_class.settings.map(&:name)).to eql(%i[server pool])
    end

    it "gives the subclass its own version counter" do
      child = subclass.new

      child.publish(pool: 2)

      expect(child.__config_version__).to be(1)
      expect(instance_a.__config_version__).to be(0)
    end
  end

  describe "finalization" do
    it "refuses to build or publish a candidate on a frozen config" do
      instance_a.finalize!

      expect { instance_a.candidate(pool: 1) }
        .to raise_error(Dry::Configurable::FrozenConfigError)
      expect { instance_a.publish(pool: 1) }
        .to raise_error(Dry::Configurable::FrozenConfigError)
    end
  end

  describe "copying" do
    it "carries the version into copies and keeps them independent" do
      instance_a.publish(pool: 5)

      [instance_a.dup, instance_a.clone].each do |copy|
        expect(copy.__config_version__).to be(1)

        copy.publish(pool: 9)

        expect(copy.__config_version__).to be(2)
        expect(copy.config.pool).to be(9)
        expect(instance_a.__config_version__).to be(1)
        expect(instance_a.config.pool).to be(5)
      end
    end
  end

  context "with a class-level (extended) config" do
    let(:app_class) do
      Class.new do
        extend Dry::Configurable

        setting :server do
          setting :address, default: "0.0.0.0"
        end
        setting :pool, default: 4

        config_validator ->(config) {
          raise Dry::Configurable::ValidationError, "pool too large" if config.pool > 100
        }
      end
    end

    it "publishes atomically and runs the class-level validator" do
      expect(app_class.publish(server: {address: "1.2.3.4"}, pool: 10)).to be(1)
      expect(app_class.config.server.address).to eql("1.2.3.4")
      expect(app_class.config.pool).to be(10)

      expect { app_class.publish(pool: 500) }
        .to raise_error(Dry::Configurable::ValidationError, "pool too large")
      expect(app_class.config.pool).to be(10)
      expect(app_class.__config_version__).to be(1)
    end

    it "isolates a subclass and carries over its validator and version" do
      app_class.publish(pool: 8)

      child = Class.new(app_class)

      expect(child.__config_version__).to be(1)
      expect(child.config.pool).to be(8)

      child.publish(pool: 16)
      expect(child.__config_version__).to be(2)
      expect(app_class.__config_version__).to be(1)

      expect { child.publish(pool: 999) }
        .to raise_error(Dry::Configurable::ValidationError, "pool too large")
      expect(app_class.settings.map(&:name)).to eql(%i[server pool])
    end
  end
end
