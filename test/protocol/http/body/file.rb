# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2019-2026, by Samuel Williams.

require "protocol/http/body/file"
require "protocol/http/response"
require "tmpdir"

# Records every open, and every read with the offset it asked for, so tests can report the actual I/O which occurred.
class RecordingOpener
	Read = Struct.new(:offset, :length)
	
	def initialize
		@opens = []
		@reads = []
	end
	
	attr :opens
	attr :reads
	
	def open(path, mode)
		@opens << path
		RecordingFile.new(::File.open(path, mode), @reads)
	end
	
	class RecordingFile
		def initialize(file, reads)
			@file = file
			@reads = reads
		end
		
		def dup
			self.class.new(@file.dup, @reads)
		end
		
		def stat
			@file.stat
		end
		
		def pread(length, offset)
			result = @file.pread(length, offset)
			
			if result
				@reads << Read.new(offset, result.bytesize)
			end
			
			return result
		end
		
		def seek(...)
			@file.seek(...)
		end
		
		def close
			@file.close
		end
		
		def closed?
			@file.closed?
		end
	end
end

describe Protocol::HTTP::Body::File do
	let(:path) {File.expand_path("file_spec.txt", __dir__)}
	let(:body) {subject.open(path)}
	
	after do
		@body&.close
	end
	
	# with '#stream?' do
	# 	it "should be streamable" do
	# 		expect(body).to be(:stream?)
	# 	end
	# end
	
	with "#join" do
		it "should read entire file" do
			expect(body.join).to be == "Hello World"
		end
	end
	
	with "#close" do
		it "should close file" do
			body.close
			
			expect(body).to be(:empty?)
			expect(body.file).to be(:closed?)
		end
	end
	
	with "#rewindable?" do
		it "should be rewindable" do
			expect(body).to be(:rewindable?)
		end
	end
	
	with "#rewind" do
		it "should rewind file" do
			expect(body.read).to be == "Hello World"
			expect(body).to be(:empty?)
			
			body.rewind
			
			expect(body).not.to be(:empty?)
			expect(body.read).to be == "Hello World"
		end
	end
	
	with "#buffered" do
		it "should return a new instance" do
			buffered = body.buffered
			
			expect(buffered).to be_a(Protocol::HTTP::Body::File)
			expect(buffered).not.to be_equal(body)
		ensure
			buffered&.close
		end
	end
	
	with "#inspect" do
		it "generates a string representation" do
			expect(body.inspect).to be =~ /Protocol::HTTP::Body::File (.*?), \d+ bytes remaining/
		end
		
		with "range" do
			let(:body) {subject.new(File.open(path), 5..10)}
			
			it "shows offset when present" do
				expect(body.inspect).to be =~ /Protocol::HTTP::Body::File (.*?) \+5, \d+ bytes remaining/
			end
		end
	end
	
	with "entire file" do
		it "should read entire file" do
			expect(body.read).to be == "Hello World"
		end
		
		it "should use binary encoding" do
			expect(::File).to receive(:open).with(path, ::File::RDONLY | ::File::BINARY)
			
			chunk = body.read
			
			expect(chunk.encoding).to be == Encoding::BINARY
		end
		
		with "#ready?" do
			it "should be ready" do
				expect(body).to be(:ready?)
			end
		end
	end
	
	with "partial file" do
		let(:body) {subject.open(path, 2...4)}
		
		it "should read specified range" do
			expect(body.read).to be == "ll"
		end
	end
	
	with "#call" do
		let(:output) {StringIO.new}
		
		it "can stream output" do
			body.call(output)
			
			expect(output.string).to be == "Hello World"
		end
		
		with "/dev/zero" do
			it "can stream partial output" do
				skip unless File.exist?("/dev/zero")
				
				body = subject.open("/dev/zero", 0...10)
				
				body.call(output)
				
				expect(output.string).to be == "\x00" * 10
			end
		end
	end
	
	with ".approve" do
		let(:directory) {Dir.mktmpdir("protocol-http-approval")}
		let(:approved_path) {File.join(directory, "approved.txt")}
		let(:opener) {RecordingOpener.new}
		
		before do
			File.binwrite(approved_path, "Hello World")
		end
		
		after do
			FileUtils.remove_entry(directory) if File.exist?(directory)
		end
		
		def approve(range = 2...4)
			subject.approve(approved_path, range, opener: opener)
		end
		
		with "head metadata" do
			it "opens once and reads nothing" do
				approval = approve
				head = approval.head
				
				expect(opener.opens.size).to be == 1
				expect(opener.reads).to be == []
				expect(head).to be_a(Protocol::HTTP::Body::Head)
				expect(head.length).to be == 2
				expect(head).to be(:empty?)
				expect(head.read).to be_nil
			end
			
			it "describes the approved segment, not the whole file" do
				approval = approve(5..9)
				
				expect(approval.offset).to be == 5
				expect(approval.length).to be == 5
				expect(approval.head.length).to be == 5
			end
			
			it "reports the whole file when no range is approved" do
				approval = subject.approve(approved_path, opener: opener)
				
				expect(approval.offset).to be == 0
				expect(approval.length).to be == 11
				expect(approval.head.length).to be == 11
			end
			
			it "keeps reporting the approved metadata after the file changes" do
				approval = approve(0...5)
				
				File.binwrite(approved_path, "HELLO World")
				
				expect(approval.head.length).to be == 5
			end
		end
		
		with "segmented delivery" do
			it "opens once, reads only the approved bytes, and stops at the range boundary" do
				approval = approve(2...4)
				body = approval.body
				
				expect(body.read).to be == "ll"
				expect(body.read).to be_nil
				
				expect(opener.opens.size).to be == 1
				expect(opener.reads).to be == [RecordingOpener::Read.new(2, 2)]
				
				body.close
			end
			
			it "reads across multiple blocks without reading past the range" do
				approval = subject.approve(approved_path, 0...5, block_size: 2, opener: opener)
				body = approval.body
				
				expect(body.read).to be == "He"
				expect(body.read).to be == "ll"
				expect(body.read).to be == "o"
				expect(body.read).to be_nil
				
				expect(opener.reads).to be == [
					RecordingOpener::Read.new(0, 2),
					RecordingOpener::Read.new(2, 2),
					RecordingOpener::Read.new(4, 1),
				]
				
				body.close
			end
			
			it "uses join for the approved range only" do
				approval = approve(0..4)
				body = approval.body
				
				expect(body.join).to be == "Hello"
				expect(opener.reads).to be == [RecordingOpener::Read.new(0, 5)]
				
				body.close
			end
			
			it "rewinds to the approved offset" do
				approval = approve(2...4)
				body = approval.body
				body.read
				
				body.rewind
				
				expect(body.read).to be == "ll"
				expect(opener.reads).to be == [
					RecordingOpener::Read.new(2, 2),
					RecordingOpener::Read.new(2, 2),
				]
				
				body.close
			end
			
			it "keeps independent readers on the same approval" do
				approval = approve(0...5)
				first = approval.body
				second = approval.body
				
				expect(first.read).to be == "Hello"
				expect(second.read).to be == "Hello"
				expect(opener.reads).to be == [
					RecordingOpener::Read.new(0, 5),
					RecordingOpener::Read.new(0, 5),
				]
				
				first.close
				second.close
			end
			
			it "stops reading after the body is closed" do
				approval = approve(0...5)
				body = approval.body
				body.close
				
				expect(body.read).to be_nil
				expect(opener.reads).to be == []
			end
			
			it "remains readable after the approval itself is closed" do
				approval = approve(0...5)
				body = approval.body
				
				# The body has its own duplicated descriptor:
				approval.close
				
				expect(body.read).to be == "Hello"
				
				body.close
			end
			
			it "refuses to create a body after the approval is closed" do
				approval = approve(0...5)
				approval.close
				
				expect{approval.body}.to raise_exception(subject::ChangedError)
			end
			
			it "refuses to read after the body's own descriptor is closed" do
				approval = approve(0...5)
				body = approval.body
				
				body.instance_variable_get(:@file).close
				
				expect{body.read}.to raise_exception(subject::ChangedError)
			end
		end
		
		with "the file changes between approval and read" do
			it "refuses to read a same-size rewrite" do
				approval = approve(0...5)
				body = approval.body
				
				File.binwrite(approved_path, "HELLO World")
				
				expect{body.read}.to raise_exception(subject::ChangedError)
				expect(opener.reads).to be == []
			end
			
			it "refuses to read a same-size rewrite through the descriptor" do
				approval = approve(0...5)
				body = approval.body
				
				# Write through a separate descriptor, leaving the approved one intact:
				::File.open(approved_path, "r+b") do |file|
					file.write("HELLO")
				end
				
				expect{body.read}.to raise_exception(subject::ChangedError)
				expect(opener.reads).to be == []
			end
			
			it "refuses to read a truncated file" do
				approval = approve(0...5)
				body = approval.body
				
				File.truncate(approved_path, 3)
				
				expect{body.read}.to raise_exception(subject::ChangedError)
				expect(opener.reads).to be == []
			end
			
			it "stops when the file changes after a read has begun" do
				approval = subject.approve(approved_path, 0...5, block_size: 2, opener: opener)
				body = approval.body
				
				expect(body.read).to be == "He"
				
				File.binwrite(approved_path, "HeLLo World")
				
				expect{body.read}.to raise_exception(subject::ChangedError)
				expect(opener.reads).to be == [RecordingOpener::Read.new(0, 2)]
			end
			
			it "refuses to read a replaced file" do
				approval = approve(0...5)
				
				replacement = approved_path + ".new"
				File.binwrite(replacement, "Hello World")
				File.rename(replacement, approved_path)
				
				expect{approval.body.read}.to raise_exception(subject::ChangedError)
			end
			
			it "refuses to read a removed file" do
				approval = approve(0...5)

				File.unlink(approved_path)

				expect{approval.body.read}.to raise_exception(subject::ChangedError)
			end
		end

		with "range shapes" do
			it "treats an inclusive end as one more byte than an exclusive end" do
				inclusive = approve(0..4).body
				exclusive = approve(0...4).body

				expect(inclusive.join).to be == "Hello"
				expect(exclusive.join).to be == "Hell"

				inclusive.close
				exclusive.close
			end

			it "allows a zero-length approval only for an empty file" do
				File.binwrite(approved_path, "")

				approval = subject.approve(approved_path, opener: opener)
				expect(approval.head.length).to be == 0
				expect(approval.body.read).to be_nil

				expect{approve(0...1)}.to raise_exception(subject::InvalidRangeError)
			end
		end

		with "invalid approvals" do
			it "rejects ranges which exceed the approved file" do
				expect{approve(0...12)}.to raise_exception(subject::InvalidRangeError)
			end
			
			it "rejects negative ranges" do
				expect{approve(-1...1)}.to raise_exception(subject::InvalidRangeError)
			end
			
			it "rejects empty ranges" do
				expect{approve(2...2)}.to raise_exception(subject::InvalidRangeError)
			end
		end
		
		with "ordinary file responses" do
			it "still reads ranges directly, without approval checks" do
				body = subject.open(approved_path, 2...4)
				
				expect(body.read).to be == "ll"
				expect(body.read).to be_nil
				
				body.close
			end
		end
		
		with "responses built from one approval" do
			it "gives a HEAD response metadata without reading, and a GET response the same segment" do
				approval = approve(0...5)
				
				head_response = Protocol::HTTP::Response[200, {}, approval.head]
				get_response = Protocol::HTTP::Response[200, {}, approval.body]
				
				expect(head_response.body.length).to be == 5
				expect(head_response.body).to be(:empty?)
				expect(opener.reads).to be == []
				
				expect(get_response.read).to be == "Hello"
				expect(opener.reads).to be == [RecordingOpener::Read.new(0, 5)]
				
				get_response.close
				approval.close
			end
		end
	end
end
