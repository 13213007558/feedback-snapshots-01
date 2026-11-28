# frozen_string_literal: true

module CanCan
  module Ability
    module Actions
      # Alias one or more actions into another one.
      #
      #   alias_action :update, :destroy, :to => :modify
      #   can :modify, Comment
      #
      # Then :modify permission will apply to both :update and :destroy requests.
      #
      #   can? :update, Comment # => true
      #   can? :destroy, Comment # => true
      #
      # This only works in one direction. Passing the aliased action into the "can?" call
      # will not work because aliases are meant to generate more generic actions.
      #
      #   alias_action :update, :destroy, :to => :modify
      #   can :update, Comment
      #   can? :modify, Comment # => false
      #
      # Unless that exact alias is used.
      #
      #   can :modify, Comment
      #   can? :modify, Comment # => true
      #
      # The following aliases are added by default for conveniently mapping common controller actions.
      #
      #   alias_action :index, :show, :to => :read
      #   alias_action :new, :to => :create
      #   alias_action :edit, :to => :update
      #
      # This way one can use params[:action] in the controller to determine the permission.
      def alias_action(*args)
        target = args.pop[:to]&.to_sym
        actions = args.map(&:to_sym)
        validate_target(target, actions)
        own_alias_actions[target] ||= []
        own_alias_actions[target] += actions
        refresh_aliased_actions
      end

      # Returns a hash of aliased actions. The key is the target and the value is an array
      # of actions aliasing the key.
      #
      # An action which conflicting abilities alias to unrelated targets is not listed
      # under any of them until +alias_migration+ binds it. See +alias_conflicts+.
      def aliased_actions
        @aliased_actions ||= default_aliased_actions
      end

      # Returns a hash of the actions which are aliased to unrelated targets by conflicting
      # abilities and have not been bound by +alias_migration+ yet. The keys are the
      # ambiguous actions and the values are their competing targets.
      #
      #   ability.alias_conflicts #=> { preview: [:read_approved, :read_revised] }
      def alias_conflicts
        ambiguous_actions.each_with_object({}) do |action, conflicts|
          conflicts[action] = claim_targets(action).sort
        end
      end

      # Removes previously aliased actions including the defaults.
      def clear_aliased_actions
        @own_alias_actions = {}
        @inherited_alias_actions = {}
        @inherited_claim_groups = {}
        @alias_bindings = {}
        @ambiguous_actions = []
        @aliased_actions = {}
        @expanded_actions = nil
      end

      protected

      # The raw alias table of this ability: target => actions. It joins the aliases
      # defined directly on this ability with those inherited from merged abilities.
      def alias_table
        own_alias_actions.each_with_object({}) do |(target, actions), result|
          result[target] = actions.dup
        end.tap do |result|
          inherited_alias_actions.each do |target, actions|
            result[target] ||= []
            actions.each { |action| result[target] << action unless result[target].include?(action) }
          end
        end
      end

      # Every group of targets claiming an action, used by +merge+ to compare abilities.
      def alias_claim_groups
        all_claim_groups
      end

      # The target bound to each conflicting action, preserved across merges.
      def alias_bindings
        @alias_bindings ||= {}
      end

      # Adds the aliases, claims and bindings of another ability and recomputes the
      # effective aliases. Aliases pointing to the same target are joined, so an action
      # one ability contributes to a target is not dropped by merging the other ability
      # last.
      def merge_aliases(ability)
        ability.alias_table.each do |target, actions|
          inherited = (inherited_alias_actions[target] ||= [])
          actions.each { |action| inherited << action unless inherited.include?(action) }
        end
        ability.alias_claim_groups.each do |action, groups|
          inherited = (inherited_claim_groups[action] ||= [])
          groups.each { |targets| inherited << targets.dup }
        end
        ability.alias_bindings.each { |action, target| merge_alias_binding(action, target) }
        refresh_aliased_actions
      end

      # Records the targets chosen for ambiguous actions. A binding is declarative: it is
      # applied whenever the action and its targets are known, so it works whether it is
      # passed on the first, the last, or every merge of a chain.
      def resolve_alias_conflicts(bindings)
        bindings.each { |action, target| merge_alias_binding(action, target) }
        refresh_aliased_actions unless bindings.empty?
      end

      private

      def default_alias_actions
        {
          read: %i[index show],
          create: [:new],
          update: [:edit]
        }
      end

      def default_aliased_actions
        default_alias_actions.each_with_object({}) { |(target, actions), result| result[target] = actions.dup }
      end

      def own_alias_actions
        @own_alias_actions ||= default_alias_actions.each_with_object({}) do |(target, actions), result|
          result[target] = actions.dup
        end
      end

      def inherited_alias_actions
        @inherited_alias_actions ||= {}
      end

      def inherited_claim_groups
        @inherited_claim_groups ||= {}
      end

      def ambiguous_actions
        @ambiguous_actions ||= []
      end

      # Inverts the aliases of this ability. All aliases defined together form one
      # interpretation, even when an action points to more than one target.
      def own_claim_groups
        targets_by_action = own_alias_actions.each_with_object({}) do |(target, actions), targets|
          actions.each { |action| (targets[action] ||= []) << target }
        end
        targets_by_action.each_with_object({}) do |(action, targets), groups|
          groups[action] = [targets]
        end
      end

      def all_claim_groups
        groups = own_claim_groups
        inherited_claim_groups.each do |action, inherited|
          (groups[action] ||= []).concat(inherited.map(&:dup))
        end
        groups
      end

      def claim_targets(action)
        all_claim_groups.fetch(action, []).flatten.uniq
      end

      # Abilities conflict when they alias the same action to targets which do not
      # overlap at all. An action every ability maps to at least one common target is not
      # a conflict.
      def conflicting_claims?(groups)
        return false if groups.size < 2

        groups.combination(2).any? { |left, right| (left & right).empty? }
      end

      def unambiguous_binding?(action, groups)
        binding = alias_bindings[action]
        !binding.nil? && groups.flatten.include?(binding)
      end

      # Derives the effective aliases from the raw table: ambiguous actions are removed
      # from every target, and an action with an explicit binding is placed under the
      # chosen target only.
      def refresh_aliased_actions
        groups = all_claim_groups
        effective = alias_table
        @ambiguous_actions = []

        groups.each do |action, claims|
          next unless conflicting_claims?(claims)
          next if unambiguous_binding?(action, claims)

          @ambiguous_actions << action
        end
        @ambiguous_actions.sort!

        @ambiguous_actions.each { |action| effective.each_value { |actions| actions.delete(action) } }
        groups.each_key do |action|
          binding = alias_bindings[action]
          next unless binding && unambiguous_binding?(action, groups[action])

          effective.each_value { |actions| actions.delete(action) }
          (effective[binding] ||= []) << action unless effective[binding].include?(action)
        end

        @aliased_actions = effective.reject { |_target, actions| actions.empty? }
        @expanded_actions = nil
      end

      def merge_alias_binding(action, target)
        action = action.to_sym
        target = target.to_sym
        existing = alias_bindings[action]
        if existing && existing != target
          raise Error, "alias_migration is configured for #{action.inspect} as both " \
                       "#{existing.inspect} and #{target.inspect}."
        end

        alias_bindings[action] = target
      end

      def ensure_no_alias_ambiguity!(action)
        action = action.to_sym
        groups = all_claim_groups.fetch(action, [])
        return if groups.empty?

        targets = groups.flatten.uniq
        binding = alias_bindings[action]
        if binding && !targets.include?(binding)
          raise Error, "alias_migration binds #{action.inspect} to #{binding.inspect}, " \
                       "but its aliases are #{targets.map(&:inspect).join(', ')}."
        end
        return unless conflicting_claims?(groups)
        return if binding

        raise AliasConflict.new(action, targets)
      end

      # Given an action, it will try to find all of the actions which are aliased to it.
      # This does the opposite kind of lookup as expand_actions.
      def aliases_for_action(action)
        results = [action]
        aliased_actions.each do |aliased_action, actions|
          results += aliases_for_action(aliased_action) if actions.include? action
        end
        results
      end

      def expanded_actions
        @expanded_actions ||= {}
      end

      # Accepts an array of actions and returns an array of actions which match.
      # This should be called before "matches?" and other checking methods since they
      # rely on the actions to be expanded.
      def expand_actions(actions)
        expanded_actions[actions] ||= begin
          expanded = []
          actions.each do |action|
            expanded << action
            if (aliases = aliased_actions[action])
              expanded += expand_actions(aliases)
            end
          end
          expanded
        end
      end
    end
  end
end
