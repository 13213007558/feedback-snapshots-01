# frozen_string_literal: true

RSpec.describe "Dry::Configurable snapshot views" do
  let(:provider_calls) { [] }

  let(:configurable_class) do
    calls = provider_calls

    Class.new do
      include Dry::Configurable

      setting :support do
        setting :provider,
          default: -> { calls << :provider; "https://support.example/provider" },
          constructor: ->(value) { value.respond_to?(:call) ? value.call : value }

        setting :regions, default: Set["us-east", "eu-west"]

        setting :internal_token, default: "top-secret", private: true

        setting :internal do
          setting :token, default: "nested-secret", private: true
          setting :rotation, default: "daily", private: true
        end
      end

      setting :audit_log, default: "audit.log", private: true
    end
  end

  let(:approved_keys) do
    {
      support: [:provider, :regions, :internal],
      audit_log: nil
    }
  end

  describe "basic shape" do
    it "returns a frozen, independent snapshot" do
      klass = configurable_class

      snapshot = klass.new.snapshot(approved_keys: approved_keys)

      expect(snapshot).to be_frozen
      expect(snapshot.values).to be_frozen
      expect(snapshot).to be_a(Dry::Configurable::Snapshot)
    end

    it "exposes only approved keys at each level" do
      klass = configurable_class

      snapshot = klass.new.snapshot(approved_keys: approved_keys)

      expect(snapshot.keys).to eq([:support])
      expect(snapshot[:support].keys).to eq([:provider, :regions])
      expect(snapshot.keys).not_to include(:audit_log)
    end

    it "raises for keys that are not visible" do
      klass = configurable_class

      snapshot = klass.new.snapshot(approved_keys: approved_keys)

      expect { snapshot[:audit_log] }.to raise_error(ArgumentError, /not a visible/)
      expect { snapshot[:support][:internal_token] }
        .to raise_error(ArgumentError, /not a visible/)
    end

    it "converts nested snapshots to plain frozen hashes with #to_h" do
      klass = configurable_class

      snapshot = klass.new.snapshot(approved_keys: approved_keys)

      expect(snapshot.to_h).to eq(
        support: {
          provider: Dry::Configurable::Snapshot::PENDING,
          regions: Dry::Configurable::Snapshot::PENDING
        }
      )
    end
  end

  describe "private settings" do
    it "omits private settings, and private-only groups, at every level" do
      klass = configurable_class

      snapshot = klass.new.snapshot(approved_keys: approved_keys)
      support = snapshot[:support]

      expect(snapshot.keys).not_to include(:audit_log)
      expect(support.keys).not_to include(:internal_token)
      expect(support.keys).not_to include(:internal)
    end

    it "does not expose private values through #to_h" do
      klass = configurable_class

      snapshot = klass.new.snapshot(approved_keys: approved_keys)

      expect(snapshot.to_h.to_s).not_to include("top-secret")
      expect(snapshot.to_h.to_s).not_to include("nested-secret")
      expect(snapshot.to_h.to_s).not_to include("audit.log")
    end
  end

  describe "lazy providers" do
    it "never triggers a provider while building a snapshot" do
      klass = configurable_class

      klass.new.snapshot(approved_keys: approved_keys)
      klass.new.snapshot(approved_keys: approved_keys)

      expect(provider_calls).to be_empty
    end

    it "does not trigger a provider when converting to a hash" do
      klass = configurable_class

      snapshot = klass.new.snapshot(approved_keys: approved_keys)
      snapshot.to_h

      expect(provider_calls).to be_empty
    end
  end

  describe "resolved values" do
    it "shows unresolved public values as PENDING" do
      klass = configurable_class

      snapshot = klass.new.snapshot(approved_keys: approved_keys)

      expect(snapshot[:support][:provider]).to be(Dry::Configurable::Snapshot::PENDING)
      expect(snapshot[:support][:regions]).to be(Dry::Configurable::Snapshot::PENDING)
    end

    it "reflects values resolved by a later normal read" do
      klass = configurable_class
      object = klass.new

      first = object.snapshot(approved_keys: approved_keys)
      object.config.support.provider

      second = object.snapshot(approved_keys: approved_keys)

      expect(first[:support][:provider]).to be(Dry::Configurable::Snapshot::PENDING)
      expect(second[:support][:provider]).to eq("https://support.example/provider")
      expect(provider_calls).to eq([:provider])
    end
  end

  describe "isolation from the source" do
    it "does not share mutable collections with the source config" do
      klass = configurable_class
      object = klass.new

      object.config.support.regions
      snapshot = object.snapshot(approved_keys: approved_keys)

      source_regions = object.config.support.regions
      source_regions << "ap-south"

      expect(snapshot[:support][:regions]).to eq(Set["us-east", "eu-west"])
      expect(object.config.support.regions).to eq(Set["us-east", "eu-west", "ap-south"])
    end

    it "keeps old snapshots usable and lets new snapshots reflect later reads" do
      klass = configurable_class
      object = klass.new

      first = object.snapshot(approved_keys: approved_keys)
      object.config.support.provider
      second = object.snapshot(approved_keys: approved_keys)

      object.config.support.regions << "ap-south"

      third = object.snapshot(approved_keys: approved_keys)

      expect(first[:support][:provider]).to be(Dry::Configurable::Snapshot::PENDING)
      expect(second[:support][:provider]).to eq("https://support.example/provider")
      expect(third[:support][:regions]).to eq(Set["us-east", "eu-west", "ap-south"])

      expect(first.to_h).to eq(
        support: {
          provider: Dry::Configurable::Snapshot::PENDING,
          regions: Dry::Configurable::Snapshot::PENDING
        }
      )
    end
  end

  describe "inheritance" do
    it "exposes the approved keys of an inherited group without evaluating defaults" do
      parent = Class.new do
        extend Dry::Configurable

        setting :support do
          setting :provider, default: "inherited-provider"
          setting :regions, default: "inherited-regions"
        end
      end

      child = Class.new(parent)

      snapshot = child.snapshot(approved_keys: [:support])

      expect(snapshot[:support].keys).to eq([:provider, :regions])
      expect(snapshot[:support][:provider]).to be(Dry::Configurable::Snapshot::PENDING)
    end

    it "shows the inherited value once it has been resolved on the child" do
      parent = Class.new do
        extend Dry::Configurable

        setting :support do
          setting :provider, default: "inherited-provider"
        end
      end

      child = Class.new(parent)
      child.config.support.provider

      snapshot = child.snapshot(approved_keys: [:support])

      expect(snapshot[:support][:provider]).to eq("inherited-provider")
    end

    it "shows explicit overrides in a same-named group on the child" do
      parent = Class.new do
        extend Dry::Configurable

        setting :support do
          setting :provider, default: "inherited-provider"
        end
      end

      child = Class.new(parent)
      child.config.support.provider = "child-provider"

      snapshot = child.snapshot(approved_keys: [:support])

      expect(snapshot[:support][:provider]).to eq("child-provider")
    end
  end

  describe "class-level approval" do
    it "uses keys approved via .snapshot_keys" do
      klass = Class.new do
        extend Dry::Configurable

        setting :support do
          setting :public_name, default: "support"
          setting :secret, default: "hidden", private: true
        end

        setting :debug, default: "debug.log"

        snapshot_keys support: [:public_name]
      end

      snapshot = klass.snapshot

      expect(snapshot.keys).to eq([:support])
      expect(snapshot[:support].keys).to eq([:public_name])
    end

    it "lets an explicit approval override the class-level approval" do
      klass = Class.new do
        extend Dry::Configurable

        setting :debug, default: "debug.log"

        snapshot_keys []
      end

      expect(klass.snapshot.keys).to be_empty
      expect(klass.snapshot(approved_keys: [:debug]).keys).to eq([:debug])
    end

    it "supports expose_keys: as an alias for approved_keys:" do
      klass = Class.new do
        extend Dry::Configurable

        setting :public_name, default: "support"
        setting :secret, default: "hidden", private: true
      end

      snapshot = klass.snapshot(expose_keys: [:public_name])

      expect(snapshot.keys).to eq([:public_name])
    end

    it "raises when both approval keywords are given" do
      klass = Class.new do
        extend Dry::Configurable

        setting :a, default: 1
        setting :b, default: 2
      end

      expect { klass.snapshot(approved_keys: [:a], expose_keys: [:b]) }
        .to raise_error(ArgumentError, /pass either approved_keys: or expose_keys:/)
    end
  end
end
