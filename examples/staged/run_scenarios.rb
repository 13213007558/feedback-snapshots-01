# frozen_string_literal: true

require_relative "article_contract"

module Staged
  # Drives the ArticleContract through the requested scenarios and prints a
  # compact, machine-readable trace of every rule execution.
  class ScenarioRunner
    def initialize(contract = ArticleContract.new, out: $stdout)
      @contract = contract
      @out = out
    end

    def call
      banner("1. DRAFT stage with a missing-field input")
      draft_missing = {
        title: "ok",
        items: [{qty: 2}, {sku: "SKU-2", qty: -1}]
      }
      trace(@contract.call(draft_missing, {request_id: "req-1", stage: :draft}))

      banner("2. APPROVAL stage with a submittable, default-generating input")
      submittable = {
        title: "Launch plan",
        audit: {reviewer: "ada"},
        items: [{sku: "SKU-1", qty: 3}]
      }
      trace(@contract.call(submittable, {request_id: "req-2", stage: :approval}))

      banner("3. APPROVAL stage where a dependency field fails the schema")
      bad_dependency = {
        title: "Launch plan",
        audit: {status: "in_review", reviewer: 123},
        items: []
      }
      trace(@contract.call(bad_dependency, {request_id: "req-3", stage: :approval}))

      banner("4. APPROVAL stage where one rule raises during execution")
      failing = {
        title: "Launch plan",
        audit: {status: "in_review", reviewer: "ada"},
        items: []
      }
      trace(@contract.call(failing, {request_id: "req-4", stage: :approval, force_error: true}))

      banner("5. Re-run the same input WITHOUT forcing the error (context is per call)")
      trace(@contract.call(failing, {request_id: "req-5", stage: :approval}))

      banner("6. No stage selected by the caller (legacy behavior preserved)")
      trace(@contract.call(submittable, {request_id: "req-6"}))
    end

    private

    def banner(text)
      @out.puts
      @out.puts "== #{text} =="
    end

    def trace(result)
      @out.puts "success?      : #{result.success?}"
      @out.puts "output        : #{result.to_h.inspect}"
      @out.puts "errors        : #{result.errors.to_h.inspect}"
      @out.puts "rule context  : #{result.context.each.to_h.inspect}"
      @out.puts "executions    :"
      result.rule_executions.each do |record|
        @out.puts format_record(record)
      end
    end

    def format_record(record)
      line = "  - #{record.outcome.inspect.ljust(26)} name=#{record.name.inspect}"
      line += " keys=#{record.keys.inspect}"
      line += " error_paths=#{record.error_paths.inspect}" unless record.error_paths.empty?
      line += " exception=#{record.exception.class}: #{record.exception.message}" if record.exception
      line
    end
  end
end

Staged::ScenarioRunner.new.call if $PROGRAM_NAME == __FILE__
