# frozen_string_literal: true
#
# Regression suite proving that an approval policy which authorizes the *actually
# executed* fields of a GraphQL query sees exactly the same set of operations that
# the runtime really performs. The focus is ordinary (read-only) queries and the
# ways selections can be re-shaped without changing their meaning:
#
#   - named fragments (`fragment F on T { ... }`)
#   - inline fragments (`... on T { ... }`)
#   - aliases (`a: field`)
#   - plain duplicate fields (same response key, no alias)
#
# For every query three independent views are captured and compared:
#
#   1. validation view  - fields the static validation/analysis pass walks
#   2. approval view    - fields the allow-list approver decides on
#   3. resolver view    - fields the runtime actually invokes a resolver for
#
# The approver must approve precisely what gets executed: no selection hidden in a
# fragment or behind an alias may slip past it, and a denied field must reject the
# whole query before any resolver for it runs.

# In the standard repo setup every spec is loaded through spec_helper via bundler.
# When the development gems are not installed (e.g. a constrained environment with
# only the runtime on the load path) fall back to loading the local library directly
# so the regression remains runnable on its own.
begin
  require "spec_helper"
rescue LoadError, Bundler::GemNotFound
  $LOAD_PATH.unshift File.expand_path("../../../lib", __dir__)
  require "graphql"
end

module FieldAuthorizationRegression
  # Canonical "Type.field" coordinates the policy allows. Everything else is denied.
  ALLOWED_FIELDS = [
    "Query.viewer",
    "Account.id",
    "Account.name",
    "Account.email",
  ].freeze

  # A field that exists on the schema but is deliberately absent from the allow-list.
  DENIED_COORDINATE = "Account.ssn"

  class Account < GraphQL::Schema::Object
    graphql_name "Account"
    description "Customer record. `ssn` is defined but not approved for general use."

    field :id, ID, null: false
    field :name, String, null: false
    field :email, String, null: false
    field :ssn, String, null: false

    def id = "acct-1"
    def name = "Ada Lovelace"
    def email = "ada@example.com"
    def ssn = "123-45-6789"
  end

  class Query < GraphQL::Schema::Object
    graphql_name "Query"

    field :viewer, Account, null: true

    def viewer
      {}
    end
  end

  # Approver built on the same Analysis::Analyzer visitor the runtime uses for
  # FieldUsage. It records each *resolved* field definition (fragments and aliases
  # are already flattened by the visitor) and rejects any coordinate not allow-listed.
  class FieldApprovalAnalyzer < GraphQL::Analysis::Analyzer
    def initialize(query)
      super
      @seen_coordinates = []
    end

    def on_leave_field(_node, _parent, visitor)
      field_defn = visitor.field_definition
      coordinate = "#{visitor.parent_type_definition.graphql_name}.#{field_defn.graphql_name}"
      @seen_coordinates << coordinate
    end

    # Returning a GraphQL error aborts execution, so denied fields never reach a resolver.
    def result
      denied = @seen_coordinates.reject { |coordinate| ALLOWED_FIELDS.include?(coordinate) }.uniq
      if denied.any?
        GraphQL::AnalysisError.new("Field not approved: #{denied.join(", ")}")
      else
        @seen_coordinates.dup
      end
    end
  end

  # Records the resolver view: one entry per FieldResolveStep the runtime executes.
  # Fields sharing a response key are merged into a single step, so the number of
  # entries here exposes the "plain duplicate field" execution convention.
  class ResolverTrace < GraphQL::Tracing::Trace
    attr_reader :calls

    def initialize(**opts)
      super
      @calls = []
    end

    def execute_field(field:, query:, ast_node:, arguments:, object:)
      @calls << {
        response_key: ast_node.alias || ast_node.name,
        coordinate: "#{field.owner.graphql_name}.#{field.graphql_name}",
      }
      super
    end
  end

  class Schema < GraphQL::Schema
    query(Query)

    # Registering the approver as a query_analyzer means real execution runs the very
    # same policy the harness calls explicitly, and an analysis error aborts the query
    # before any field resolver is invoked.
    query_analyzer(FieldApprovalAnalyzer)
  end

  module Harness
    # Runs a query through the three stages and returns each stage's view plus the
    # raw response. The schema also registers FieldApprovalAnalyzer as a
    # query_analyzer, so the response shows whether the same policy blocks execution.
    #
    #   :validation_errors - static validation (parse + type/rules checks) view
    #   :approval          - the allow-list approver's decision for the query
    #   :resolver_calls    - one entry per resolver the runtime actually invoked
    def run(query_string)
      # Stage 1 - validation. The policy layer only runs on valid documents, mirroring
      # GraphQL::Analysis.analyze_multiplex which skips invalid queries.
      validation_errors = Schema.validate(query_string)

      trace = ResolverTrace.new
      query = GraphQL::Query.new(Schema, query_string, context: { trace: trace })

      if validation_errors.any?
        # Stage 2 never runs for an invalid document.
        approval_result = nil
        response = query.result
      else
        # Stage 2 - approval, then stage 3 - execution with the resolver trace.
        approval_result = GraphQL::Analysis.analyze_query(query, [FieldApprovalAnalyzer]).first
        response = query.result
      end

      {
        validation_errors: validation_errors,
        approval: approval_result,
        resolver_calls: trace.calls,
        response: response,
      }
    end
  end
end

RSpec.describe "field-level approval vs. actual execution" do
  include FieldAuthorizationRegression::Harness

  # Coordinates the runtime actually invoked a resolver for, de-duplicated.
  def resolver_coordinates(calls)
    calls.map { |call| call[:coordinate] }.uniq
  end

  # The approval visitor emits coordinates bottom-up (a parent field is left after
  # its children), while the resolver runs top-down. "Same set of operations" is an
  # order-independent property, so the two views are compared as multisets.
  def expect_same_operations(result, expected_coordinates)
    expect(result[:validation_errors]).to be_empty
    expect(result[:approval]).to match_array(expected_coordinates)
    expect(resolver_coordinates(result[:resolver_calls])).to match_array(expected_coordinates)
  end

  describe "validation stage" do
    it "accepts well-formed fragment and alias queries before approval runs" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            ...F
            ... on Account { other: name }
          }
        }
        fragment F on Account { id }
      GRAPHQL

      expect(result[:validation_errors]).to be_empty
      expect(result[:approval]).to be_a(Array)
    end

    it "rejects an unknown field at validation, before the approver decides" do
      result = run(<<~GRAPHQL)
        query { viewer { nonExistentField } }
      GRAPHQL

      expect(result[:validation_errors]).not_to be_empty
      # Validation failure means the document never reaches the field approver.
      expect(result[:approval]).to be_nil
      expect(result[:resolver_calls]).to be_empty
    end
  end

  describe "approver sees the fields that really execute" do
    it "covers a plain query with no fragments or aliases" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            id
            name
          }
        }
      GRAPHQL

      expect_same_operations(result, %w[Query.viewer Account.id Account.name])
      expect(result[:response]["errors"]).to be_nil
    end

    it "flattens a named fragment into the same executed coordinates" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            id
            ...AccountFields
          }
        }
        fragment AccountFields on Account {
          name
          email
        }
      GRAPHQL

      expect_same_operations(result, %w[Query.viewer Account.id Account.name Account.email])
      expect(result[:response]["data"]["viewer"].keys).to eq(%w[id name email])
    end

    it "flattens an inline fragment into the same executed coordinates" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            id
            ... on Account {
              name
            }
          }
        }
      GRAPHQL

      expect_same_operations(result, %w[Query.viewer Account.id Account.name])
    end

    it "counts aliased fields as separate response keys but one field definition" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            primary: name
            secondary: name
          }
        }
      GRAPHQL

      # The approver authorizes field definitions: both aliases resolve to the same
      # coordinate, yet it observes the field twice while walking the document.
      expect(result[:approval]).to match_array(
        ["Query.viewer", "Account.name", "Account.name"]
      )

      # The runtime keeps distinct aliases as distinct FieldResolveSteps.
      name_calls = result[:resolver_calls].select { |call| call[:coordinate] == "Account.name" }
      expect(name_calls.map { |call| call[:response_key] }).to eq(%w[primary secondary])
      expect(resolver_coordinates(result[:resolver_calls])).to match_array(%w[Query.viewer Account.name])
      expect(result[:response]["data"]["viewer"].keys).to eq(%w[primary secondary])
    end

    it "handles named fragment, inline fragment and alias together" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            ...ViewerId
            ... on Account {
              display: name
            }
            email
          }
        }
        fragment ViewerId on Account {
          id
        }
      GRAPHQL

      expect_same_operations(result, %w[Query.viewer Account.id Account.name Account.email])
      expect(result[:response]["data"]["viewer"].keys).to eq(%w[id display email])
    end
  end

  describe "allow / deny combinations on the small schema" do
    it "accepts a query that only selects allow-listed fields" do
      result = run(<<~GRAPHQL)
        query { viewer { id name email } }
      GRAPHQL

      expect_same_operations(result, %w[Query.viewer Account.id Account.name Account.email])
      expect(result[:response]["errors"]).to be_nil
    end

    it "rejects when a denied field is selected directly" do
      result = run(<<~GRAPHQL)
        query { viewer { id ssn } }
      GRAPHQL

      expect(result[:approval]).to be_a(GraphQL::AnalysisError)
      expect(result[:approval].message).to include(FieldAuthorizationRegression::DENIED_COORDINATE)
      expect(result[:response]["errors"].first["message"]).to include("not approved")
      # The query aborts during analysis: no resolver (allowed or denied) ever runs.
      expect(result[:resolver_calls]).to be_empty
    end

    it "rejects a denied field hidden inside a named fragment" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            id
            ...SecretFields
          }
        }
        fragment SecretFields on Account {
          ssn
        }
      GRAPHQL

      expect(result[:approval]).to be_a(GraphQL::AnalysisError)
      expect(result[:approval].message).to include(FieldAuthorizationRegression::DENIED_COORDINATE)
      expect(result[:response]["data"]).to be_nil
      expect(result[:resolver_calls]).to be_empty
    end

    it "rejects a denied field hidden inside an inline fragment" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            ... on Account {
              ssn
            }
          }
        }
      GRAPHQL

      expect(result[:approval]).to be_a(GraphQL::AnalysisError)
      expect(result[:approval].message).to include(FieldAuthorizationRegression::DENIED_COORDINATE)
      expect(result[:resolver_calls]).to be_empty
    end

    it "rejects a denied field even when it is aliased" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            taxId: ssn
          }
        }
      GRAPHQL

      expect(result[:approval]).to be_a(GraphQL::AnalysisError)
      # The approver keys off the field definition, not the response alias.
      expect(result[:approval].message).to include(FieldAuthorizationRegression::DENIED_COORDINATE)
      expect(result[:response]["data"]).to be_nil
      expect(result[:resolver_calls]).to be_empty
    end
  end

  describe "plain duplicate fields follow the execution merge convention" do
    it "merges the same field selected twice into one resolver invocation" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            name
            name
          }
        }
      GRAPHQL

      # The analysis visitor walks both AST nodes, so approval observes the field twice.
      expect(result[:approval]).to match_array(
        ["Query.viewer", "Account.name", "Account.name"]
      )

      # But identical response keys collapse to a single FieldResolveStep / resolver call.
      name_calls = result[:resolver_calls].select { |call| call[:coordinate] == "Account.name" }
      expect(name_calls.size).to eq(1)
      expect(name_calls.first[:response_key]).to eq("name")

      # And the response carries a single key.
      expect(result[:response]["data"]["viewer"].keys).to eq(%w[name])
    end

    it "keeps an aliased duplicate separate from the plain field" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            name
            aliasName: name
          }
        }
      GRAPHQL

      name_calls = result[:resolver_calls].select { |call| call[:coordinate] == "Account.name" }
      expect(name_calls.map { |call| call[:response_key] }).to eq(%w[name aliasName])
      expect(name_calls.size).to eq(2)
      expect(result[:response]["data"]["viewer"].keys).to eq(%w[name aliasName])
    end

    it "merges duplicate fields contributed from different fragment shapes" do
      result = run(<<~GRAPHQL)
        query {
          viewer {
            name
            ...NameOnce
            ... on Account {
              name
            }
          }
        }
        fragment NameOnce on Account {
          name
        }
      GRAPHQL

      name_calls = result[:resolver_calls].select { |call| call[:coordinate] == "Account.name" }
      # Same response key "name" regardless of where the selection came from -> one step.
      expect(name_calls.size).to eq(1)
      expect(result[:response]["data"]["viewer"].keys).to eq(%w[name])
    end
  end
end
