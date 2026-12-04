# frozen_string_literal: true

# YardProvenance: a release-audit index layer on top of YARD's persisted
# registry.
#
# It combines (a) YARD's own registry / Proxy resolution with (b) an
# independent Ripper-backed scan of the fixture sources, so the release tool
# can answer, for every API object:
#   * the stable identity that survives file-load reordering and reopen,
#   * which definition site is finally displayed,
#   * which comment source supplied the displayed description/tags,
#   * which references are resolved and which are still pending and what
#     evidence is missing.
#
# The canonical provenance records are deterministic for a given complete
# input regardless of parse order. YARD's native merge view is retained
# separately because its first-registered identity map can make the primary
# file / winning docstring order-dependent.

require 'json'
require 'digest'
require 'fileutils'
require 'pathname'
require 'optparse'
require 'time'
require 'ripper'
require 'stringio'

module YardProvenance
  SCHEMA = 'yard-provenance-index/1'
  VERSION = '1.0.0'
  REPO_ROOT = File.expand_path('../..', __dir__)
  YARD_LIB = ENV['YARD_PROVENANCE_YARD_LIB'] || File.join(REPO_ROOT, 'lib')
  $LOAD_PATH.unshift(YARD_LIB) unless $LOAD_PATH.include?(YARD_LIB)
  require 'yard'

  BUILTIN_TYPE_NAMES = %w[
    String Integer Float Numeric Complex Rational Array Hash Set Symbol Object
    BasicObject Proc Method UnboundMethod Module Class Struct Range Regexp
    Time Date DateTime TrueClass FalseClass NilClass Boolean Exception
    StandardError RuntimeError ArgumentError TypeError NameError NoMethodError
    Enumerable Comparable Kernel Data IO File Dir
  ].freeze

  module_function

  def now_iso
    Time.now.utc.strftime('%Y-%m-%dT%H:%M:%SZ')
  end

  def sha256(text)
    Digest::SHA256.hexdigest(text.to_s)
  end

  def short_hash(value)
    sha256(value)[0, 12]
  end

  def rel_path(path, project_dir)
    return nil if path.nil?
    path = File.expand_path(path)
    base = File.expand_path(project_dir)
    begin
      Pathname.new(path).relative_path_from(Pathname.new(base)).to_s
    rescue ArgumentError
      File.basename(path)
    end
  end

  def comment_line?(line)
    line.to_s.lstrip.start_with?('#')
  end

  # Strip the `#` comment markers from a block of comment lines.
  def strip_comment_markers(text)
    text.to_s.lines.map { |line| line.sub(/^\s*#\s?/, '').rstrip }.join("\n")
  end

  # First prose paragraph of a comment block (before the first blank or tag).
  def summary_from_comment(text)
    summary = []
    strip_comment_markers(text).each_line do |raw|
      line = raw.rstrip
      break if line.strip.empty? || line.strip.start_with?('@')
      summary << line.strip
    end
    summary.join(' ')
  end

  def parse_doc_tags(doc_text)
    doc = YARD::Docstring.new(doc_text, nil)
    doc.tags.map do |tag|
      {
        'name' => tag.tag_name,
        'text' => tag.text,
        'types' => tag.types,
        'ref_name' => tag.respond_to?(:name) ? tag.name : nil
      }
    end
  rescue StandardError => e
    [{ 'name' => '__parse_error__', 'text' => e.message, 'types' => nil, 'ref_name' => nil }]
  end
end

require_relative 'yard_provenance/scanner'
require_relative 'yard_provenance/indexer'
require_relative 'yard_provenance/merger'
require_relative 'yard_provenance/report'
require_relative 'yard_provenance/cli'
