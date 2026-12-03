# frozen_string_literal: true

# = uri/merge_trace.rb
#
# Opt-in forensic record for URI::Generic#merge.
#
# A trace keeps the base, the relative URI, and the result of every merge
# step as independent snapshots.  For each component it also records where
# the step's final value came from, so callers can reconstruct after the
# fact which step actually decided the host, the path, and the query, and
# which components were merely defaulted.
#
# The record never changes what merge returns; it is only written when a
# trace object is passed explicitly.

module URI
  class MergeTrace
    # Components tracked at each step.  +registry+ is omitted because it
    # is reported by URI::File while other subclasses do not.
    COMPONENTS = %i[
      scheme userinfo host port path query fragment opaque
    ].freeze

    # Where the value of one component came from at one merge step.
    #
    # * +:input+    - present in the base URI that started the chain
    # * +:base+     - carried over from this step's base URI unchanged
    # * +:relative+ - supplied (or deliberately re-supplied) by the
    #                 relative URI passed to this step
    # * +:default+  - produced by the scheme's default (e.g. port 80)
    # * +:absent+   - not present after this step
    class Decision
      attr_reader :component, :step, :source, :reason, :value, :detail

      def initialize(component:, step:, source:, reason:, value:, detail: nil)
        @component = component
        @step = step
        @source = source
        @reason = reason
        @value = value
        @detail = detail
      end

      def inherited?
        source == :base
      end

      def default?
        source == :default
      end

      def absent?
        source == :absent
      end

      def to_h
        {
          component: component,
          step: step,
          source: source,
          reason: reason,
          value: value,
          detail: detail,
        }
      end
    end

    # One merge operation.  +base+, +relative+, and +output+ are frozen
    # component snapshots taken before and after the operation; the
    # matching +*_text+ values are the independent text records.
    class Step
      attr_reader :index, :branch, :base, :relative, :output,
                  :base_text, :relative_text, :output_text, :decisions

      def initialize(index:, branch:, base:, relative:, output:, base_text:,
                     relative_text:, output_text:, decisions:)
        @index = index
        @branch = branch
        @base = base
        @relative = relative
        @output = output
        @base_text = base_text
        @relative_text = relative_text
        @output_text = output_text
        @decisions = decisions
      end

      def decision(component)
        decisions.fetch(component)
      end

      # Components whose value this step took from the relative URI, i.e.
      # what the caller actually supplied at this step.
      def supplied
        decisions.each_value.select { |d| d.source == :relative }.map(&:component)
      end

      # Components this step left untouched.
      def carried
        decisions.each_value.select { |d| d.source == :base }.map(&:component)
      end

      # Components the step filled in from scheme defaults.
      def defaulted
        decisions.each_value.select { |d| d.source == :default }.map(&:component)
      end

      def to_h
        {
          index: index,
          branch: branch,
          base: base.dup,
          relative: relative.dup,
          output: output.dup,
          base_text: base_text,
          relative_text: relative_text,
          output_text: output_text,
          decisions: decisions.each_with_object({}) { |(k, v), h| h[k] = v.to_h },
        }
      end
    end

    attr_reader :origin, :origin_text, :origin_decisions, :steps, :result
    attr_accessor :origin_input

    def initialize
      @origin = nil
      @origin_text = nil
      @origin_decisions = nil
      @origin_input = nil
      @steps = []
      @result = nil
      @provenance = nil
    end

    # Convenience builder: merge +relatives+ over +base+ in order and
    # return the trace; the URI result is available as #result.  Passing
    # +base+ as the original String keeps its written form, which lets
    # the origin decisions tell an explicit default port from an implied
    # one even though URI#to_s drops it.
    def self.trace(base, relatives)
      trace = new
      if base.is_a?(URI::Generic)
        uri = base
      else
        trace.origin_input = base
        uri = URI.parse(base)
      end
      relatives.each { |relative| uri = uri.merge(relative, trace: trace) }
      trace
    end

    # Called by URI::Generic#merge.  +relative_input+ is the exact object
    # the caller passed, retained when it was a String.
    def record(base_uri, relative_uri, result_uri, branch, relative_input: nil)
      base = snapshot(base_uri)
      relative = snapshot(relative_uri)
      output = snapshot(result_uri)

      unless @steps.empty?
        unless snapshots_equal?(@steps.last.output, base) &&
               @steps.last.output_text == base_uri.to_s
          raise ArgumentError, "trace already belongs to a different merge chain"
        end
      end

      if @origin.nil?
        @origin = base
        @origin_text = @origin_input || base_uri.to_s
        @origin_decisions = origin_decisions_for(
          base_uri, base, @origin_input, @origin_text
        )
      end

      index = @steps.size
      decisions = {}
      COMPONENTS.each do |component|
        decisions[component] = decision_for(
          component, base, relative, output, branch, result_uri, index
        )
      end

      step = Step.new(
        index: index,
        branch: branch,
        base: base,
        relative: relative,
        output: output,
        base_text: base_uri.to_s,
        relative_text: relative_input.is_a?(String) ? relative_input.dup : relative_uri.to_s,
        output_text: result_uri.to_s,
        decisions: decisions,
      )
      @steps << step
      @result = result_uri
      @provenance = nil
      step
    end

    # For each component, the last step that made a non-inheritance
    # decision for it.  A component that never changed reports the origin
    # decision instead.  This is the answer to "which decision did the
    # final address come from".
    def provenance
      @provenance ||= recomputed_provenance
    end

    # Rebuilds #provenance using only the stored per-step snapshots, with
    # no reference to any URI object.  #provenance itself is defined in
    # terms of this method; calling it explicitly is how a consumer
    # double-checks the summary against the raw records.
    #
    # A step that merely carried a value over (source :base) does not
    # take ownership of it; any other decision (including a scheme
    # default re-established by an authority change) does.
    def recomputed_provenance
      result = {}
      COMPONENTS.each do |component|
        decision = origin_decisions && origin_decisions[component]
        steps.each do |step|
          step_decision = step.decisions[component]
          decision = step_decision unless step_decision.inherited?
        end
        result[component] = decision
      end
      result
    end

    # Checks the record against itself:
    #
    # * the first step's base equals the recorded origin,
    # * every step's base equals the previous step's output,
    # * the last step's output equals #result,
    # * every decision's value equals the step's output snapshot, and
    # * each step's supplied/carried/defaulted sets partition the
    #   components exactly as its decisions describe.
    def consistent?
      return false if @origin.nil? || @steps.empty? || @result.nil?
      return false unless snapshots_equal?(@origin, @steps.first.base)

      @steps.each_cons(2) do |previous, current|
        return false unless snapshots_equal?(previous.output, current.base)
        return false unless previous.output_text == current.base_text
      end

      return false unless snapshots_equal?(@steps.last.output, snapshot(@result))
      return false unless @steps.last.output_text == @result.to_s

      @steps.each do |step|
        COMPONENTS.each do |component|
          decision = step.decisions[component]
          return false unless decision.value == step.output[component]
          return false unless %i[input base relative default absent].include?(decision.source)
        end
        return false unless decision_partition?(step)
      end

      provenance_ok?
    end

    def to_h
      {
        origin: @origin && @origin.dup,
        origin_text: @origin_text,
        steps: @steps.map(&:to_h),
        result: @result && @result.to_s,
        provenance: provenance.each_with_object({}) { |(k, v), h| h[k] = v && v.to_h },
      }
    end

    private

    def decision_partition?(step)
      groups = step.decisions.values.group_by(&:source)
      [
        [:supplied, :relative],
        [:carried, :base],
        [:defaulted, :default],
      ].all? do |method, source|
        listed = step.public_send(method).sort
        derived = (groups[source] || []).map(&:component).sort
        listed == derived
      end
    end

    def provenance_ok?
      origin_decisions.nil? ||
        COMPONENTS.all? { |component| origin_decisions[component].value == origin[component] }
    end

    def snapshot(uri)
      values = {
        scheme: uri.scheme,
        userinfo: uri.userinfo,
        host: uri.host,
        port: uri.port,
        path: uri.path,
        query: uri.query,
        fragment: uri.fragment,
        opaque: uri.opaque,
      }
      values.each do |component, value|
        values[component] = value.dup.freeze if value.is_a?(String)
      end
      values.freeze
    end

    def snapshots_equal?(left, right)
      COMPONENTS.all? { |component| left[component] == right[component] }
    end

    # Raw split of the origin's written form.  RFC 3986 split returns
    # [scheme, userinfo, host, port, registry, path, opaque, query,
    # fragment]; a nil port means the port was not written, even when the
    # resulting URI object carries the scheme default.  Only a String
    # origin can be split; a URI origin is reported as implicit.
    def origin_decisions_for(uri, values, origin_input, _text)
      raw = begin
        uri.parser.split(origin_input) if origin_input.is_a?(String)
      rescue StandardError
        nil
      end
      raw_port = raw && raw[3]

      decisions = {}
      COMPONENTS.each do |component|
        value = values[component]
        source, reason, detail =
          if value.nil?
            [:absent, :not_present, nil]
          elsif component == :port && value == uri.default_port
            if raw_port && !raw_port.empty?
              [:input, :explicit_default_port, { written: raw_port }]
            else
              [:default, :default_port, { default_port: uri.default_port }]
            end
          elsif component == :path && value == ''
            [:default, :empty_path, nil]
          else
            [:input, :present_in_input, nil]
          end
        decisions[component] = Decision.new(
          component: component, step: nil, source: source,
          reason: reason, value: value, detail: detail
        )
      end
      decisions
    end

    def decision_for(component, base, relative, output, branch, result_uri, index)
      source, reason, detail =
        case branch
        when :absolute_uri
          absolute_decision(component, relative, output, result_uri)
        when :empty_reference
          empty_reference_decision(component, base, relative, output)
        when :authority
          authority_decision(component, base, relative, output, result_uri)
        else
          path_branch_decision(component, base, relative, output, branch)
        end

      Decision.new(
        component: component, step: index, source: source,
        reason: reason, value: output[component], detail: detail
      )
    end

    def absolute_decision(component, relative, output, result_uri)
      if component == :port && relative[:port].nil? && !output[:port].nil?
        [:default, :default_port, { default_port: result_uri.default_port }]
      else
        [:relative, :absolute_uri, nil]
      end
    end

    def empty_reference_decision(component, base, relative, output)
      case component
      when :fragment
        if relative[:fragment].nil?
          [:base, :inherited_fragment, nil]
        else
          [:relative, :explicit_fragment, { previous: base[:fragment] }]
        end
      when :query
        [:base, :inherited_query, nil]
      else
        inherited_decision(component, base, output)
      end
    end

    def authority_decision(component, base, relative, output, result_uri)
      case component
      when :scheme, :opaque
        inherited_decision(component, base, output)
      when :userinfo, :host
        [:relative, :authority, { previous: base[component] }]
      when :port
        if relative[:port].nil?
          if output[:port].nil?
            [:absent, :authority_without_port, nil]
          else
            [:default, :default_port, { default_port: result_uri.default_port }]
          end
        else
          [:relative, :authority, { previous: base[:port] }]
        end
      when :path
        [:relative, :authority_path, { previous: base[:path], relative: relative[:path] }]
      when :query
        if relative[:query].nil?
          [:absent, :cleared_by_relative, nil]
        else
          [:relative, :explicit_query, { previous: base[:query] }]
        end
      when :fragment
        if relative[:fragment].nil?
          [:absent, :cleared_by_relative, nil]
        else
          [:relative, :explicit_fragment, { previous: base[:fragment] }]
        end
      else
        inherited_decision(component, base, output)
      end
    end

    def path_branch_decision(component, base, relative, output, branch)
      case component
      when :scheme, :userinfo, :host, :port, :opaque
        inherited_decision(component, base, output)
      when :path
        case branch
        when :empty_relative_path
          [:base, :empty_relative_path, { relative: relative[:path] }]
        when :path_unchanged
          inherited_decision(component, base, output)
        when :absolute_path
          [:relative, :absolute_path, { previous: base[:path], relative: relative[:path] }]
        else
          [:relative, :merged_path, { previous: base[:path], relative: relative[:path] }]
        end
      when :query
        if relative[:query].nil?
          [:absent, :cleared_by_relative, nil]
        else
          [:relative, :explicit_query, { previous: base[:query] }]
        end
      when :fragment
        if relative[:fragment].nil?
          [:absent, :cleared_by_relative, nil]
        else
          [:relative, :explicit_fragment, { previous: base[:fragment] }]
        end
      else
        inherited_decision(component, base, output)
      end
    end

    def inherited_decision(component, base, output)
      if output[component] == base[component]
        [:base, :no_change, nil]
      else
        [:relative, :changed, nil]
      end
    end
  end
end
