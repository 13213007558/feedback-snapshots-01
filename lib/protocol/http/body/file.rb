# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2019-2026, by Samuel Williams.

require_relative "../error"
require_relative "head"
require_relative "readable"

module Protocol
	module HTTP
		module Body
			# A body which reads from a file.
			class File < Readable
				# The default block size.
				BLOCK_SIZE = 64*1024
				
				# The default mode for opening files.
				MODE = ::File::RDONLY | ::File::BINARY
				
				# Raised when an approved file no longer matches the file which was approved.
				class ChangedError < Error
				end
				
				# Raised when an approved range cannot be resolved against the approved file.
				class InvalidRangeError < ArgumentError
				end
				
				# Open a file at the given path.
				#
				# @parameter path [String] the path to the file.
				def self.open(path, *arguments, **options)
					self.new(::File.open(path, MODE), *arguments, **options)
				end
				
				# Open a file and capture an approval for a segment of it.
				#
				# The file is opened once and the descriptor is retained for the lifetime of the approval. Both the metadata returned by {Approval#head} and the bytes returned by {Approval#body} are derived from that single approved descriptor.
				#
				# @parameter path [String] the path to the file.
				# @parameter range [Range | Nil] the approved range of bytes, or `nil` for the entire file.
				# @parameter options [Hash] additional options for {Approval.open}.
				# @returns [Approval] the approval.
				def self.approve(path, range = nil, **options)
					Approval.open(path, range, **options)
				end
				
				# An approval for a specific file segment.
				#
				# The approval opens the file once and keeps that descriptor for the lifetime of the approval. Metadata is derived from the descriptor's stat, and {Body} reads bytes only from the same descriptor, so a later change to the path cannot redirect the delivery. Two checks guard the delivery: the path must still refer to the approved file, and the descriptor must not have been truncated or rewritten.
				#
				# ~~~ ruby
				# approval = Protocol::HTTP::Body::File.approve("/path/to/file.txt", 100...200)
				# head = approval.head     # => Body::Head with length 100
				# body = approval.body     # => reads bytes 100...199 only
				# approval.close
				# ~~~
				class Approval
					# Open a file and keep the descriptor as the approval.
					#
					# @parameter path [String] the path to the file.
					# @parameter range [Range | Nil] the approved range of bytes, or `nil` for the entire file.
					# @parameter mode [Integer] the mode to open the file with.
					# @parameter block_size [Integer] the block size to use when reading the body.
					# @parameter opener [Class] the object used to open the file, usually `::File`.
					# @returns [Approval] the approval.
					def self.open(path, range = nil, mode: MODE, block_size: BLOCK_SIZE, opener: ::File)
						file = opener.open(path, mode)
						
						begin
							return self.new(path, file, range, block_size: block_size)
						rescue
							file.close
							raise
						end
					end
					
					# Initialize an approval from an already open file.
					#
					# @parameter path [String] the path the file was opened from.
					# @parameter file [::File] the open file descriptor.
					# @parameter range [Range | Nil] the approved range of bytes, or `nil` for the entire file.
					# @parameter block_size [Integer] the block size to use when reading the body.
					def initialize(path, file, range = nil, block_size: BLOCK_SIZE)
						@path = path
						@file = file
						@stat = file.stat
						@block_size = block_size
						
						@range = resolve_range(range, @stat.size)
						@offset = @range&.min || 0
						@length = @range ? range_length(@range) : @stat.size
					end
					
					# @attribute [String] the path the file was opened from.
					attr :path
					
					# @attribute [::File] the open file descriptor which was approved.
					attr :file
					
					# @attribute [::File::Stat] the stat captured when the file was approved.
					attr :stat
					
					# @attribute [Range | Nil] the approved range, or `nil` for the entire file.
					attr :range
					
					# @attribute [Integer] the offset of the approved range.
					attr :offset
					
					# @attribute [Integer] the number of approved bytes.
					attr :length
					
					# @attribute [Integer] the block size used when reading the body.
					attr :block_size
					
					# @returns [Integer] the size of the file when it was approved.
					def size
						@stat.size
					end
					
					# @returns [Boolean] whether the approved file descriptor has been closed.
					def closed?
						@file.closed?
					end
					
					# The metadata for a response which will only send headers.
					#
					# The length comes from the approval snapshot; no additional open or read occurs.
					#
					# @returns [Head] a head body with the approved length.
					def head
						Head.new(@length)
					end
					
					# A body which reads only the approved segment from the approved descriptor.
					#
					# The descriptor is duplicated for each body, so multiple bodies may read independently.
					#
					# @returns [Body] the approved body.
					def body
						if closed?
							raise ChangedError, "Approved file descriptor is closed: #{@path.inspect}!"
						end
						
						Body.new(self, @file.dup)
					end
					
					# Verify that the approved file still matches the approved snapshot.
					#
					# @parameter file [::File | Nil] the descriptor to verify, defaults to the approved descriptor.
					# @raises [ChangedError] if the file was modified, truncated, replaced or removed.
					# @returns [Boolean] `true` if the approval is still valid.
					def verify!(file = @file)
						if file.closed?
							raise ChangedError, "Approved file descriptor is closed: #{@path.inspect}!"
						end
						
						begin
							path_stat = ::File.stat(@path)
						rescue SystemCallError => error
							raise ChangedError, "Approved file is no longer accessible: #{@path.inspect}: #{error.message}"
						end
						
						unless same_identity?(path_stat, @stat)
							raise ChangedError, "Approved file was replaced: #{@path.inspect}!"
						end
						
						unless same_snapshot?(path_stat, @stat)
							raise ChangedError, "Approved file changed: #{@path.inspect}!"
						end
						
						stat = file.stat
						
						unless same_identity?(stat, @stat)
							raise ChangedError, "Approved file descriptor was replaced: #{@path.inspect}!"
						end
						
						unless same_snapshot?(stat, @stat)
							raise ChangedError, "Approved file changed: #{@path.inspect}!"
						end
						
						return true
					end
					
					# Close the approved descriptor. Any bodies which already duplicated it remain usable.
					def close
						@file.close unless @file.closed?
					end
					
					# A body which reads an approved range and verifies the approval around every read.
					class Body < Protocol::HTTP::Body::File
						# Initialize the approved body.
						#
						# The body uses positional reads, so multiple bodies for the same approval can read independently without disturbing each other.
						#
						# @parameter approval [Approval] the approval to read from.
						# @parameter file [::File] the duplicated descriptor to read from.
						def initialize(approval, file)
							@approval = approval
							@file = file
							@range = approval.range
							@offset = approval.offset
							@length = @remaining = approval.length
							@block_size = approval.block_size
							@position = @offset
						end
						
						# Read the next chunk of the approved range.
						#
						# @returns [String | Nil] the next chunk, or `nil` if the approved range is fully read.
						def read
							return nil unless @remaining > 0
							
							@approval.verify!(@file)
							
							if chunk = @file.pread([@remaining, @block_size].min, @position)
								@approval.verify!(@file)
								
								@position += chunk.bytesize
								@remaining -= chunk.bytesize
								
								return chunk
							else
								raise ChangedError, "Approved file ended before the approved range was read: #{@approval.path.inspect}!"
							end
						end
						
						# Read all remaining approved bytes.
						#
						# @returns [String] the remaining approved bytes.
						def join
							return "" if @remaining == 0
							
							@approval.verify!(@file)
							
							expected = @remaining
							
							buffer = @file.pread(expected, @position)
							
							@approval.verify!(@file)
							
							if buffer.nil?
								raise ChangedError, "Approved file did not contain the approved range: #{@approval.path.inspect}!"
							end
							
							if buffer.bytesize != expected
								raise ChangedError, "Approved file returned #{buffer.bytesize} of #{expected} approved bytes: #{@approval.path.inspect}!"
							end
							
							@position += buffer.bytesize
							@remaining = 0
							
							return buffer
						end
						
						# Rewind to the beginning of the approved range.
						def rewind
							@approval.verify!(@file)
							
							@position = @offset
							@remaining = @length
						end
						
						# Return a new body for the same approval, using a duplicate of this descriptor.
						#
						# @returns [Body] the new body.
						def buffered
							self.class.new(@approval, @file.dup)
						end
						
						# Close the body's descriptor, if it is not already closed.
						#
						# @parameter error [Exception | Nil] the error that caused the body to be closed.
						def close(error = nil)
							@file.close unless @file.closed?
							@remaining = 0
						end
						
						# Inspect the approved body.
						#
						# @returns [String] a string representation of the body.
						def inspect
							"#<#{self.class} #{@approval.path.inspect} +#{@offset}, #{@remaining} bytes remaining>"
						end
					end
					
					private
					
					# Resolve and validate the approved range against the file size.
					def resolve_range(range, size)
						return nil if range.nil?
						
						unless range.is_a?(::Range)
							raise InvalidRangeError, "Expected a Range, got #{range.inspect}!"
						end
						
						first = range.begin
						last = range.end
						
						unless first.is_a?(Integer) and last.is_a?(Integer)
							raise InvalidRangeError, "Range bounds must be integers: #{range.inspect}!"
						end
						
						if first < 0 or last < 0
							raise InvalidRangeError, "Range bounds must not be negative: #{range.inspect}!"
						end
						
						length = range_length(range)
						
						if length <= 0
							raise InvalidRangeError, "Range must contain at least one byte: #{range.inspect}!"
						end
						
						if range.exclude_end? ? last > size : last >= size
							raise InvalidRangeError, "Range exceeds the approved file size #{size}: #{range.inspect}!"
						end
						
						return range
					end
					
					# @returns [Integer] the number of bytes in the range.
					def range_length(range)
						if range.exclude_end?
							range.end - range.begin
						else
							range.end - range.begin + 1
						end
					end
					
					# @returns [Boolean] whether two stats describe the same snapshot.
					def same_snapshot?(left, right)
						left.dev == right.dev and
							left.ino == right.ino and
							left.size == right.size and
							left.mtime == right.mtime and
							left.ctime == right.ctime
					end
					
					# @returns [Boolean] whether two stats describe the same file.
					def same_identity?(left, right)
						left.dev == right.dev and left.ino == right.ino
					end
				end
				
				# Initialize the file body with the given file.
				#
				# @parameter file [::File] the file to read from.
				# @parameter range [Range] the range of bytes to read from the file.
				# @parameter size [Integer] the size of the file, if known.
				# @parameter block_size [Integer] the block size to use when reading from the file.
				def initialize(file, range = nil, size: file.size, block_size: BLOCK_SIZE)
					@file = file
					@range = range
					
					@block_size = block_size
					
					if range
						@file.seek(range.min)
						@offset = range.min
						@length = @remaining = range.size
					else
						@file.seek(0)
						@offset = 0
						@length = @remaining = size
					end
				end
				
				# Close the file.
				#
				# @parameter error [Exception | Nil] the error that caused the file to be closed.
				def close(error = nil)
					@file.close
					@remaining = 0
					
					super
				end
				
				# @attribute [::File] file the file to read from.
				attr :file
				
				# @attribute [Integer] the offset to read from.
				attr :offset
				
				# @attribute [Integer] the number of bytes to read.
				attr :length
				
				# @returns [Boolean] whether more data should be read.
				def empty?
					@remaining == 0
				end
				
				# @returns [Boolean] whether the body is ready to be read, always true for files.
				def ready?
					true
				end
				
				# Returns a copy of the body, by duplicating the file descriptor, including the same range if specified.
				#
				# @returns [File] the duplicated body.
				def buffered
					self.class.new(@file.dup, @range, block_size: @block_size)
				end
				
				# Rewind the file to the beginning of the range.
				def rewind
					@file.seek(@offset)
					@remaining = @length
				end
				
				# @returns [Boolean] whether the body is rewindable, generally always true for seekable files.
				def rewindable?
					true
				end
				
				# Read the next chunk of data from the file.
				#
				# @returns [String | Nil] the next chunk of data, or nil if the file is fully read.
				def read
					if @remaining > 0
						amount = [@remaining, @block_size].min
						
						if chunk = @file.read(amount)
							@remaining -= chunk.bytesize
							
							return chunk
						end
					end
				end
				
				# def stream?
				# 	true
				# end
				
				# def call(stream)
				# 	IO.copy_stream(@file, stream, @remaining)
				# ensure
				# 	stream.close
				# end
				
				# Read all the remaining data from the file and return it as a single string.
				#
				# @returns [String] the remaining data.
				def join
					return "" if @remaining == 0
					
					buffer = @file.read(@remaining)
					
					@remaining = 0
					
					return buffer
				end
				
				# Inspect the file body.
				#
				# @returns [String] a string representation of the file body.
				def inspect
					if @offset > 0
						"#<#{self.class} #{@file.inspect} +#{@offset}, #{@remaining} bytes remaining>"
					else
						"#<#{self.class} #{@file.inspect}, #{@remaining} bytes remaining>"
					end
				end
			end
		end
	end
end
