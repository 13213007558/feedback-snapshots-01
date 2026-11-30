# frozen_string_literal: true

require_relative 'release_support/projection'

module Psych
  # ReleaseSupport turns a Ruby configuration into YAML that can be attached
  # to a release ticket.
  #
  # A release only exposes the fields a ticket needs: +publish+ projects the
  # configuration through a field specification before serializing it.  A local
  # backup keeps everything, so +backup+ serializes the untouched configuration
  # in full.  +export+ runs the common flow - publish first, then back up - and
  # returns both artifacts together.
  #
  #   result = Psych::ReleaseSupport.export(config, fields: ["name", "meta"])
  #   result.published_yaml # projected YAML for the ticket
  #   result.backup_yaml    # complete YAML for the local backup
  class ReleaseSupport
    # The two YAML documents produced by the common export flow.
    Export = Struct.new(:published_yaml, :backup_yaml) do
      def to_h
        { published: published_yaml, backup: backup_yaml }
      end

      def to_a
        [published_yaml, backup_yaml]
      end

      def to_s
        "published:\n#{published_yaml}\nbackup:\n#{backup_yaml}"
      end
    end

    class << self
      # Return a plain-Ruby projection of +config+ using +fields+ to choose the
      # visible fields.  +strategy+ controls how an object reference that is
      # encountered more than once is represented (see Projection).
      def project(config, fields:, strategy: Projection::ALIAS)
        Projection.new(fields, strategy: strategy).call(config)
      end

      # Serialize the projected view of +config+ for a release ticket.
      def publish(config, fields:, strategy: Projection::ALIAS, **dump_options)
        projected = project(config, fields: fields, strategy: strategy)
        Psych.dump(projected, **dump_options)
      end

      # Serialize the complete, unfiltered +config+ for a local backup.
      def backup(config, **dump_options)
        Psych.dump(config, **dump_options)
      end

      # Run the common export flow: publish a projected view, then take a full
      # local backup.  The original +config+ is never modified.
      def export(config, fields:, strategy: Projection::ALIAS, **dump_options)
        published = publish(config, fields: fields, strategy: strategy, **dump_options)
        backed_up = backup(config, **dump_options)
        Export.new(published, backed_up)
      end
    end
  end
end
