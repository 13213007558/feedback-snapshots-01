# frozen_string_literal: true

require "dry/system/stubs"

RSpec.describe "Production launch parity" do
  module ProductionLaunchParity
    DB_URL = "sqlite::memory"
    DEPENDENCY_KEY = "core.db.conn"
    UPSTREAM_DEPENDENCY_KEY = "db.conn"

    class RealConnection
      attr_reader :url

      def initialize(url:)
        @url = url
        ProductionLaunchParity.real_creations << self
      end
    end

    class StubConnection
      attr_reader :url

      def initialize(url:)
        @url = url
      end
    end

    class Service
      attr_reader :conn

      def initialize(conn:)
        @conn = conn
      end
    end

    class << self
      attr_accessor :real_creations

      def provider_starts
        @provider_starts ||= 0
      end

      def reset!
        self.real_creations = []
        @provider_starts = 0
      end

      def record_provider_start
        @provider_starts = provider_starts + 1
      end
    end
  end

  before do
    ProductionLaunchParity.reset!
  end

  let(:import_namespace) { :core }
  let(:upstream) { build_upstream }
  let(:production) { build_production(upstream, namespace: import_namespace) }
  let(:test_stub) { ProductionLaunchParity::StubConnection.new(url: db_url) }
  let(:test) { build_test(test_stub) }
  let(:db_url) { ProductionLaunchParity::DB_URL }

  def build_upstream
    Class.new(Dry::System::Container) do
      setting :db_url

      configure do |config|
        config.name = :launch_parity_upstream
        config.db_url = ProductionLaunchParity::DB_URL
      end

      register_provider(:db, namespace: "db") do
        start do
          ProductionLaunchParity.record_provider_start
          register(
            :conn,
            ProductionLaunchParity::RealConnection.new(
              url: target_container.config.db_url
            )
          )
        end
      end
    end
  end

  def build_production(upstream, namespace:)
    production = Class.new(Dry::System::Container) do
      setting :db_url

      configure do |config|
        config.name = :launch_parity_production
        config.db_url = ProductionLaunchParity::DB_URL
      end

      import from: upstream, as: namespace
    end

    production.register("app.service") do
      ProductionLaunchParity::Service.new(
        conn: production[ProductionLaunchParity::DEPENDENCY_KEY]
      )
    end

    production
  end

  def build_test(stub)
    test = Class.new(Dry::System::Container) do
      setting :db_url

      configure do |config|
        config.name = :launch_parity_test
        config.db_url = ProductionLaunchParity::DB_URL
      end

      enable_stubs!

      register(ProductionLaunchParity::DEPENDENCY_KEY) do
        raise "stubbed dependency placeholder must never be constructed"
      end
    end

    test.stub(ProductionLaunchParity::DEPENDENCY_KEY, stub)
    test.register("app.service") do
      ProductionLaunchParity::Service.new(
        conn: test[ProductionLaunchParity::DEPENDENCY_KEY]
      )
    end

    test
  end

  shared_examples "matching production and test launch paths" do
    it "resolves the shared identifier to different implementations from the same settings" do
      production_dependency = production[ProductionLaunchParity::DEPENDENCY_KEY]
      test_dependency = test[ProductionLaunchParity::DEPENDENCY_KEY]

      expect(production_dependency).to be_instance_of(ProductionLaunchParity::RealConnection)
      expect(production_dependency.url).to eq(db_url)
      expect(test_dependency).to be(test_stub)
      expect(test_dependency.url).to eq(db_url)

      expect(production.config.db_url).to eq(db_url)
      expect(test.config.db_url).to eq(db_url)
    end

    it "starts the real provider once and records a single real component creation" do
      production[ProductionLaunchParity::DEPENDENCY_KEY]
      test[ProductionLaunchParity::DEPENDENCY_KEY]

      expect(ProductionLaunchParity.provider_starts).to eq(1)
      expect(ProductionLaunchParity.real_creations.size).to eq(1)
      expect(upstream.providers[:db].statuses).to eq(%i[prepare start])
    end

    it "wires the final dependency object into the booted service on both paths" do
      production_dependency = production[ProductionLaunchParity::DEPENDENCY_KEY]
      test_dependency = test[ProductionLaunchParity::DEPENDENCY_KEY]

      expect(production["app.service"].conn).to be(production_dependency)
      expect(production["app.service"].conn.url).to eq(db_url)

      expect(test["app.service"].conn).to be(test_dependency)
      expect(test["app.service"].conn.url).to eq(db_url)
    end

    it "resolves the production dependency through the imported container" do
      production_dependency = production[ProductionLaunchParity::DEPENDENCY_KEY]

      expect(production_dependency)
        .to be(upstream[ProductionLaunchParity::UPSTREAM_DEPENDENCY_KEY])
      expect(production.keys).not_to include(ProductionLaunchParity::UPSTREAM_DEPENDENCY_KEY)
    end
  end

  context "lazy resolution before finalization" do
    include_examples "matching production and test launch paths"

    it "resolves without finalizing either container" do
      production[ProductionLaunchParity::DEPENDENCY_KEY]
      test[ProductionLaunchParity::DEPENDENCY_KEY]

      expect(production).not_to be_finalized
      expect(upstream).not_to be_finalized
      expect(test).not_to be_finalized
    end

    context "with a mismatched import namespace" do
      let(:import_namespace) { :wrong }

      it "does not let the available test stub excuse the production misconfiguration" do
        expect(test[ProductionLaunchParity::DEPENDENCY_KEY]).to be(test_stub)

        expect { production[ProductionLaunchParity::DEPENDENCY_KEY] }
          .to raise_error(Dry::Core::Container::KeyError)

        expect(ProductionLaunchParity.real_creations).to be_empty
        expect(ProductionLaunchParity.provider_starts).to eq(0)
      end
    end
  end

  context "fresh containers finalized" do
    before do
      production.finalize!
      test.finalize!
    end

    include_examples "matching production and test launch paths"

    it "finalizes the upstream container while importing the dependency" do
      expect(upstream).to be_finalized
      expect(production).to be_finalized
      expect(test).to be_finalized
    end

    context "with a mismatched import namespace" do
      let(:import_namespace) { :wrong }

      it "does not let the available test stub excuse the production misconfiguration" do
        expect(test[ProductionLaunchParity::DEPENDENCY_KEY]).to be(test_stub)

        expect(production.keys).to include("wrong.db.conn")
        expect(production.keys).not_to include(ProductionLaunchParity::DEPENDENCY_KEY)

        expect { production["app.service"] }
          .to raise_error(Dry::Core::Container::KeyError)

        expect(ProductionLaunchParity.provider_starts).to eq(1)
        expect(ProductionLaunchParity.real_creations.size).to eq(1)
      end
    end
  end

  context "end-to-end launch sequence" do
    it "lazy-resolves first, then finalizes brand-new containers with the same outcomes" do
      first_upstream = build_upstream
      first_production = build_production(first_upstream, namespace: :core)
      first_test = build_test(test_stub)

      first_production_dependency = first_production[ProductionLaunchParity::DEPENDENCY_KEY]
      expect(first_production_dependency)
        .to be_instance_of(ProductionLaunchParity::RealConnection)
      expect(first_test[ProductionLaunchParity::DEPENDENCY_KEY]).to be(test_stub)

      expect(ProductionLaunchParity.provider_starts).to eq(1)
      expect(ProductionLaunchParity.real_creations.size).to eq(1)

      fresh_upstream = build_upstream
      fresh_production = build_production(fresh_upstream, namespace: :core)
      fresh_stub = ProductionLaunchParity::StubConnection.new(url: db_url)
      fresh_test = build_test(fresh_stub)

      fresh_production.finalize!
      fresh_test.finalize!

      fresh_production_dependency = fresh_production[ProductionLaunchParity::DEPENDENCY_KEY]
      expect(fresh_production_dependency)
        .to be_instance_of(ProductionLaunchParity::RealConnection)
      expect(fresh_production_dependency)
        .to be(fresh_upstream[ProductionLaunchParity::UPSTREAM_DEPENDENCY_KEY])
      expect(fresh_test[ProductionLaunchParity::DEPENDENCY_KEY]).to be(fresh_stub)

      expect(fresh_production["app.service"].conn).to be(fresh_production_dependency)
      expect(fresh_test["app.service"].conn).to be(fresh_stub)

      expect(ProductionLaunchParity.provider_starts).to eq(2)
      expect(ProductionLaunchParity.real_creations.size).to eq(2)
      expect(fresh_upstream.providers[:db].statuses).to eq(%i[prepare start])
    end
  end
end
