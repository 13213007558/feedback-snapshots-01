# frozen_string_literal: false

module REXMLTests
  class TestXPathExplanation < Test::Unit::TestCase
    include REXML

    XML = <<-XML
<policy xmlns:p="urn:public">
  <p:entry id="1">public one</p:entry>
  <scope xmlns:p="urn:private">
    <p:entry id="2">protected two</p:entry>
    <inner><p:entry id="3">protected three</p:entry></inner>
  </scope>
  <p:entry id="4">public four</p:entry>
</policy>
    XML

    PUBLIC = "urn:public"
    PRIVATE = "urn:private"

    def setup
      @document = Document.new(XML, :compress_whitespace => :all)
    end

    def test_service_scenario_end_to_end
      # 1. A normal query over the two same-named entries.  The ordinary
      #    result keeps the original nodes in document order; the report
      #    gives locations only for the approved namespace and counts the
      #    rest.
      ordinary = XPath.match(@document, "//*[local-name()='entry']")
      assert_equal(["1", "2", "3", "4"],
                   ordinary.collect {|node| node["id"] })

      explanation = XPath.explain(@document,
                                  "//*[local-name()='entry']",
                                  {},
                                  {},
                                  :public_namespaces => [PUBLIC])
      assert_equal(ordinary, explanation.results)
      ordinary.zip(explanation.results) do |expected, actual|
        assert_same(expected, actual)
      end
      report = explanation.to_h
      assert_equal(4, report[:matched])
      assert_equal(2, report[:anonymous])
      assert_equal(["/policy/p:entry[1]", "/policy/p:entry[2]"],
                   report[:public].collect {|entry| entry[:location]})

      explanation = XPath.explain(@document,
                                  "//p:entry",
                                  {"p" => PUBLIC},
                                  {},
                                  :public_namespaces => [PUBLIC])
      assert_equal(["1", "4"],
                   explanation.results.collect {|node| node["id"]})

      # 2. The subtree rebinds "p" to the protected namespace.  A query
      #    that starts there still matches the same prefix, but the report
      #    follows the nodes' actual namespace.
      scope = @document.root.elements["scope"]
      subtree = XPath.match(scope, ".//p:entry")
      assert_equal(["2", "3"], subtree.collect {|node| node["id"] })
      subtree_explanation = XPath.explain(scope,
                                          ".//p:entry",
                                          nil,
                                          {},
                                          :public_namespaces => [PUBLIC])
      assert_equal(subtree, subtree_explanation.results)
      subtree_report = subtree_explanation.to_h
      assert_equal(2, subtree_report[:matched])
      assert_equal(2, subtree_report[:anonymous])
      assert_equal([], subtree_report[:public])

      # 3. A placeholder query fails during parsing.  The report can name
      #    the phase, and neither the variable value nor any document text
      #    appears in the serialized report.
      secret = "protected two"
      error = XPath.explain(@document,
                            "//p:entry[@id=$field",
                            {"p" => PUBLIC},
                            {"field" => secret},
                            :public_namespaces => [PUBLIC])
      assert_true(error.error?)
      error_report = error.to_h
      assert_equal(:error, error_report[:status])
      assert_equal(:parse, error_report[:phase])
      serialized = [error.to_s,
                    error_report.inspect,
                    error.inspect,
                    error.as_json.inspect].join("\n")
      assert_not_include(serialized, secret)
      assert_not_include(serialized, "protected three")
      assert_not_include(serialized, "$field")
      assert_not_include(serialized, "urn:private")
    end

    def test_public_and_anonymous_counts
      explanation = XPath.explain(@document,
                                  "//p:entry",
                                  {"p" => PRIVATE},
                                  {},
                                  :public_namespaces => [PUBLIC])
      assert_true(explanation.success?)
      assert_equal(2, explanation.matched_count)
      assert_equal(2, explanation.anonymous_count)
      report = explanation.to_h
      assert_equal(:ok, report[:status])
      assert_equal(2, report[:matched])
      assert_equal(2, report[:anonymous])
      assert_equal([], report[:public])
    end

    def test_public_locations_follow_actual_nodes
      # The mapping says "private", so the query matches the two protected
      # entries.  The report must follow the nodes that were actually hit,
      # not the prefix in the query.
      explanation = XPath.explain(@document,
                                  "//p:entry",
                                  {"p" => PRIVATE},
                                  {},
                                  :public_namespaces => [PUBLIC])
      assert_equal([], explanation.to_h[:public])
      assert_equal(["2", "3"], explanation.results.collect {|node| node["id"]})
    end

    def test_public_locations_are_structural
      explanation = XPath.explain(@document,
                                  "//p:entry",
                                  {"p" => PUBLIC},
                                  {},
                                  :public_namespaces => [PUBLIC])
      report = explanation.to_h
      assert_equal(["1", "4"],
                   explanation.results.collect {|node| node["id"]})
      assert_equal(["/policy/p:entry[1]", "/policy/p:entry[2]"],
                   report[:public].collect {|entry| entry[:location]})
      assert_equal([PUBLIC, PUBLIC],
                   report[:public].collect {|entry| entry[:namespace]})
      assert_equal(0, report[:anonymous])
    end

    def test_query_entry_ignores_rebound_prefix_for_classification
      # A query written with the "public" prefix can reach nodes in the
      # protected subtree through a wildcard step; each hit is classified by
      # its own namespace.
      explanation = XPath.explain(@document,
                                  "//*[local-name()='entry']",
                                  {"p" => PUBLIC},
                                  {},
                                  :public_namespaces => [PUBLIC])
      report = explanation.to_h
      assert_equal(4, report[:matched])
      assert_equal(2, report[:anonymous])
      assert_equal(["/policy/p:entry[1]", "/policy/p:entry[2]"],
                   report[:public].collect {|entry| entry[:location]})
    end

    def test_subtree_entry_uses_same_rule
      scope = @document.root.elements["scope"]
      # Started from the protected subtree, the same prefix in the query is
      # bound against the nodes that are actually hit, not against the
      # caller's mapping.
      explanation = XPath.explain(scope,
                                  ".//p:entry",
                                  nil,
                                  {},
                                  :public_namespaces => [PUBLIC])
      # With no caller mapping the subtree rebinds the prefix for the query
      # evaluation, so the same prefix reaches the protected nodes.  The
      # explanation follows exactly the same evaluation and then classifies
      # each hit by its real namespace.
      results = XPath.match(scope, ".//p:entry")
      assert_equal(results, explanation.results)
      report = explanation.to_h
      assert_equal(2, report[:matched])
      assert_equal(2, report[:anonymous])
      assert_equal([], report[:public])
      assert_equal(["2", "3"],
                   explanation.results.collect {|node| node["id"]})
    end

    def test_results_keep_document_order_and_identity
      nodes = XPath.match(@document, "//p:entry")
      explanation = XPath.explain(@document,
                                  "//p:entry",
                                  nil,
                                  {},
                                  :restricted_namespaces => [PRIVATE])
      assert_equal(nodes, explanation.results)
      nodes.zip(explanation.results) do |expected, actual|
        assert_same(expected, actual)
      end
      assert_equal(["1", "2", "3", "4"],
                   explanation.results.collect {|node| node["id"]})
    end

    def test_protected_ancestor_hides_location
      xml = <<-XML
<policy>
  <scope xmlns="urn:private">
    <name>protected</name>
  </scope>
</policy>
      XML
      document = Document.new(xml)
      explanation = XPath.explain(document,
                                  "//name",
                                  nil,
                                  {},
                                  :public_namespaces => ["urn:public"])
      report = explanation.to_h
      assert_equal(1, report[:anonymous])
      assert_equal([], report[:public])
    end

    def test_public_text_inside_public_element
      explanation = XPath.explain(@document,
                                  "//p:entry/text()",
                                  {"p" => PUBLIC},
                                  {},
                                  :restricted_namespaces => [PRIVATE])
      report = explanation.to_h
      locations = report[:public].collect {|entry| entry[:location] }
      assert_equal(["/policy/p:entry[1]/text()",
                    "/policy/p:entry[2]/text()"],
                   locations)
      assert_equal(0, report[:anonymous])
    end

    def test_report_never_calls_node_to_s_or_inspect
      protected_entry = @document.root.elements["scope"].elements["inner"].
                          elements["p:entry"]
      protected_entry.define_singleton_method(:to_s) { "LEAKED-NODE" }
      protected_entry.define_singleton_method(:inspect) { "LEAKED-NODE" }
      explanation = XPath.explain(@document,
                                  "//*[local-name()='entry']",
                                  nil,
                                  {},
                                  :public_namespaces => [PUBLIC])
      serialized = [explanation.to_s,
                    explanation.to_h.inspect,
                    explanation.as_json.inspect,
                    explanation.inspect].join("\n")
      assert_not_include(serialized, "LEAKED-NODE")
      assert_equal(4, explanation.to_h[:matched])
      assert_equal(2, explanation.to_h[:anonymous])
    end

    def test_error_reports_phase_without_leaking_text
      variable = "protected two"
      explanation = XPath.explain(@document,
                                  "//p:entry[@id=$field",
                                  {"p" => PUBLIC},
                                  {"field" => variable},
                                  :public_namespaces => [PUBLIC])
      assert_true(explanation.error?)
      report = explanation.to_h
      assert_equal(:error, report[:status])
      assert_equal(:parse, report[:phase])
      assert_equal("NoMethodError", report[:error])
      serialized = explanation.to_s
      report_values = report.values.flatten.join(" ")
      assert_not_include(serialized, variable)
      assert_not_include(report_values, variable)
      assert_not_include(serialized, "protected three")
      assert_not_include(serialized, "urn:private")
      assert_not_include(serialized, "//p:entry")
    end

    def test_error_in_evaluation_reports_evaluate_phase
      explanation = XPath.explain(@document,
                                  "//p:entry[substring($field)]",
                                  {"p" => PUBLIC},
                                  {"field" => "protected two"},
                                  :public_namespaces => [PUBLIC])
      assert_true(explanation.error?)
      assert_equal(:evaluate, explanation.to_h[:phase])
      assert_not_include(explanation.to_s, "protected two")
    end

    def test_scalar_result_is_not_a_node_match
      explanation = XPath.explain(@document,
                                  "count(//p:entry)",
                                  nil,
                                  {},
                                  :public_namespaces => [PUBLIC])
      report = explanation.to_h
      assert_equal(0, report[:matched])
      assert_equal(0, report[:anonymous])
      assert_equal(1, report[:values])
    end

    def test_document_result_is_public
      explanation = XPath.explain(@document,
                                  "/",
                                  nil,
                                  {},
                                  :public_namespaces => [PUBLIC])
      report = explanation.to_h
      assert_equal([{:location => "/", :node_type => :document}],
                   report[:public])
    end

    def test_invalid_arguments_report_setup_phase
      explanation = XPath.explain(@document, "//p:entry", "not a mapping")
      report = explanation.to_h
      assert_equal(:setup, report[:phase])
      assert_equal("TypeError", report[:error])
      assert_equal([], report[:public])
    end

    def test_debug_output_is_not_in_report
      explanation = XPath.explain(@document,
                                  "//p:entry",
                                  {"p" => PRIVATE},
                                  {},
                                  {:debug => true},
                                  :public_namespaces => [PUBLIC])
      report = explanation.to_h
      assert_equal(2, report[:anonymous])
      serialized = report.inspect
      assert_not_include(serialized, "protected two")
      assert_not_include(serialized, "urn:private")
    end
  end
end
