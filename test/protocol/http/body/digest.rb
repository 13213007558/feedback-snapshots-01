# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "tmpdir"
require "stringio"
require "zlib"

require "protocol/http/body/readable"
require "protocol/http/body/buffered"
require "protocol/http/body/file"
require "protocol/http/body/rewindable"
require "protocol/http/body/deflate"
require "protocol/http/body/wrapper"

# A file that records how many times it is closed and seeked, so the lifecycle can be checked independently.
class CountingFile < ::File
	def initialize(...)
		super
		@close_count = 0
		@seek_count = 0
	end
	
	attr :close_count
	attr :seek_count
	
	def close(error = nil)
		@close_count += 1
		super()
	end
	
	def seek(...)
		@seek_count += 1
		super
	end
end

# A single-use, non-rewindable source which counts reads and closes. The first chunk must survive a digest request.
class CountingStream < Protocol::HTTP::Body::Readable
	def initialize(chunks)
		@chunks = chunks
		@index = 0
		@read_count = 0
		@close_count = 0
	end
	
	attr :read_count
	attr :close_count
	
	def read
		@read_count += 1
		@chunks[@index].tap{@index += 1}
	end
	
	def close(error = nil)
		@close_count += 1
		super()
	end
end

# A stateless transformation wrapper; rewindability is inherited from the wrapped body.
class UpcaseTransform < Protocol::HTTP::Body::Wrapper
	def read
		if chunk = super
			chunk.upcase
		end
	end
end

# Claims to be rewindable but cannot actually rewind, so a digest request must fail loudly without consuming data.
class FailingRewind < Protocol::HTTP::Body::Wrapper
	def rewindable?
		true
	end
	
	def rewind
		raise RuntimeError, "Rewind is not supported!"
	end
end

# Claims to be rewindable but fails while being read for the digest.
class FailingRead < Protocol::HTTP::Body::Wrapper
	def rewindable?
		true
	end
	
	def read
		raise RuntimeError, "Could not read ahead!"
	end
end

describe "Protocol::HTTP::Body::Readable#digest" do
	let(:content) {"REPEAT-" * 8 + "TAIL"}
	let(:range) {14...42}
	let(:segment) {content.byteslice(range)}
	let(:path) {File.join(Dir.tmpdir, "protocol-http-digest-#{Process.pid}.bin")}
	
	def before
		File.binwrite(path, content)
	end
	
	def after(error = nil)
		@body&.close(error)
		File.delete(path) if File.exist?(path)
	end
	
	with "a rewindable local file segment" do
		it "computes the digest before any chunk is read and restores the start" do
			file = CountingFile.open(path, "rb")
			@body = Protocol::HTTP::Body::File.new(file, range)
			seek_baseline = file.seek_count
			
			digest = @body.digest
			expected = Digest::SHA256.hexdigest(segment)
			
			expect(digest).to be_a(Digest::SHA256)
			expect(digest.hexdigest).to be == expected
			# Two seeks: one to reach the start before reading, one to restore it afterwards:
			expect(file.seek_count - seek_baseline).to be == 2
			# No bytes were consumed for the real transfer and the file is back at the segment start:
			expect(file.pos).to be == range.min
			expect(file.close_count).to be == 0
			
			# The subsequently sent bytes are exactly what was digested:
			sent = @body.join
			expect(sent).to be == segment
			expect(Digest::SHA256.hexdigest(sent)).to be == digest.hexdigest
			
			@body.close
			expect(file.close_count).to be == 1
			@body = nil
		end
		
		it "covers the whole representation when a small part was already read" do
			file = CountingFile.open(path, "rb")
			@body = Protocol::HTTP::Body::File.new(file, range)
			
			first = @body.read
			expect(first).not.to be(:nil?)
			position_after_read = file.pos
			
			digest = @body.digest
			
			expect(digest.hexdigest).to be == Digest::SHA256.hexdigest(segment)
			# Rewound past the consumed chunk back to the agreed start, not left at the read position:
			expect(file.pos).to be == range.min
			expect(file.pos).not.to be == position_after_read
			
			sent = @body.join
			expect(sent).to be == segment
			expect(Digest::SHA256.hexdigest(sent)).to be == digest.hexdigest
		end
	end
	
	with "a transforming wrapper" do
		it "digests the transformed (upcased) representation and replays it identically" do
			file = CountingFile.open(path, "rb")
			@body = UpcaseTransform.new(Protocol::HTTP::Body::File.new(file, range))
			
			@body.read # pre-read one transformed chunk before asking for the digest
			digest = @body.digest
			
			expected = segment.upcase
			expect(digest.hexdigest).to be == Digest::SHA256.hexdigest(expected)
			expect(file.pos).to be == range.min
			
			sent = @body.join
			expect(sent).to be == expected
			expect(Digest::SHA256.hexdigest(sent)).to be == digest.hexdigest
		end
		
		it "digests a gzip-compressed representation and matches an independent record" do
			file = CountingFile.open(path, "rb")
			@body = Protocol::HTTP::Body::Rewindable.new(
				Protocol::HTTP::Body::Deflate.for(Protocol::HTTP::Body::File.new(file, range))
			)
			
			digest = @body.digest
			sent = @body.join
			
			independent_file = CountingFile.open(path, "rb")
			independent_body = Protocol::HTTP::Body::Rewindable.new(
				Protocol::HTTP::Body::Deflate.for(Protocol::HTTP::Body::File.new(independent_file, range))
			)
			independent = independent_body.join
			
			expect(sent).to be == independent
			expect(digest.hexdigest).to be == Digest::SHA256.hexdigest(independent)
			expect(Zlib::GzipReader.new(StringIO.new(sent)).read).to be == segment
		ensure
			independent_body&.close
		end
		
		it "still digests the complete compressed representation after a partial read" do
			file = CountingFile.open(path, "rb")
			@body = Protocol::HTTP::Body::Rewindable.new(
				Protocol::HTTP::Body::Deflate.for(Protocol::HTTP::Body::File.new(file, range))
			)
			
			expect(@body.read).not.to be(:nil?)
			
			digest = @body.digest
			sent = @body.join
			
			independent_file = CountingFile.open(path, "rb")
			independent_body = Protocol::HTTP::Body::Rewindable.new(
				Protocol::HTTP::Body::Deflate.for(Protocol::HTTP::Body::File.new(independent_file, range))
			)
			independent = independent_body.join
			
			expect(sent).to be == independent
			expect(digest.hexdigest).to be == Digest::SHA256.hexdigest(independent)
			expect(Zlib::GzipReader.new(StringIO.new(sent)).read).to be == segment
		ensure
			independent_body&.close
		end
	end
	
	with "a single-use, non-rewindable stream" do
		let(:first_chunk) {"first-one-shot"}
		let(:source) {CountingStream.new([first_chunk, "second", "third"])}
		
		it "returns nil without taking the first chunk" do
			expect(source.rewindable?).to be == false
			
			digest = source.digest
			
			expect(digest).to be(:nil?)
			# Nothing was read or closed merely to answer the digest request:
			expect(source.read_count).to be == 0
			expect(source.close_count).to be == 0
			
			# The first chunk is still delivered to the real transfer:
			expect(source.read).to be == first_chunk
			expect(source.read_count).to be == 1
			
			source.close
			expect(source.close_count).to be == 1
		end
		
		it "does not disturb a transport that does not enable the capability" do
			body = Protocol::HTTP::Body::Readable.new
			
			expect(body.rewindable?).to be == false
			expect(body.digest).to be(:nil?)
		end
	end
	
	with "a rewind that cannot be guaranteed" do
		it "raises instead of returning a misleading digest" do
			file = CountingFile.open(path, "rb")
			@body = FailingRewind.new(Protocol::HTTP::Body::File.new(file, range))
			
			expect do
				@body.digest
			end.to raise_exception(RuntimeError, message: be =~ /rewind/i)
			
			# The failure happens on the first rewind, before any body data is read:
			expect(file.pos).to be == range.min
			expect(file.close_count).to be == 0
		end
		
		it "propagates a failure while reading the body for the digest" do
			@body = FailingRead.new(Protocol::HTTP::Body::Buffered.new(["data"]))
			
			expect do
				@body.digest
			end.to raise_exception(RuntimeError, message: be =~ /read ahead/)
		end
	end
	
	with "an empty rewindable body" do
		it "returns a digest of the empty representation" do
			@body = Protocol::HTTP::Body::Buffered.new([])
			
			digest = @body.digest
			
			expect(digest).to be_a(Digest::SHA256)
			expect(digest.hexdigest).to be == Digest::SHA256.hexdigest("")
			expect(@body.join).to be(:nil?)
		end
	end
end
