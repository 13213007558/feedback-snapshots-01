# frozen_string_literal: true

require_relative 'common'
require 'digest'
require 'find'

root = ForensicsCommon::PACKAGE_ROOT
entries = []

# Every file inside forensics/ except the manifest itself.
Find.find(root) do |path|
  next if File.directory?(path)
  next if File.basename(path) == 'MANIFEST.sha256'
  relative = Pathname.new(path).relative_path_from(Pathname.new(root)).to_s
  entries << [relative, path]
end

# The adapter sources under test live in the rackup workspace (outside forensics/).
%w[
  ../lib/rackup/handler/cgi.rb
  ../lib/rackup/handler/webrick.rb
  ../lib/rackup/handler.rb
].each do |relative|
  absolute = File.expand_path(relative, root)
  entries << [relative, absolute] if File.file?(absolute)
end

lines = entries.sort_by(&:first).map do |relative, absolute|
  digest = Digest::SHA256.file(absolute).hexdigest
  "#{digest}  #{relative}"
end

manifest = File.join(root, 'MANIFEST.sha256')
File.binwrite(manifest, lines.join("\n") + "\n")
puts "MANIFEST.sha256: #{lines.size} files"
