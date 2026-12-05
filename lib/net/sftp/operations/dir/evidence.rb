require 'digest/sha2'
require 'securerandom'

module Net; module SFTP; module Operations; module DirEvidence

  # A single directory member as the server presented it: the directory it
  # came from, its position in the listing, its name, and the listing entry.
  # The name is used only to apply the visibility rule and to match a later
  # download; a receipt exposes only the salted token.
  class Item
    attr_reader :path, :index, :name, :entry

    def initialize(path, index, entry, salt)
      @path = path
      @index = index
      @entry = entry
      @name = entry.name
      @salt = salt
    end

    # A stable identity for this member within this observer: the directory
    # and its name, hashed with a secret salt chosen when the observer is
    # created. Two readings of the same directory agree on the token; the
    # same display name in another directory does not, and a receipt cannot
    # be used to test a guessed name.
    def token
      Digest::SHA256.hexdigest("#{@salt}\0#{path}\0#{name}")[0, 24]
    end

    def remote
      ::File.join(path, name)
    end
  end

  # Per-directory read state.
  #
  # +requests+ counts opendir calls. +pages+ counts readdir replies that
  # carried entries; an EOF reply is not a page. +unannounced+ is the number
  # of readdirs asked for but not yet answered when the receipt is frozen:
  # members of those pages were never requested from the server and cannot
  # be named or counted.
  class Read
    attr_reader :path

    def initialize(path)
      @path = path
      @requests = 0
      @pages = 0
      @unannounced = 0
      @opened = false
      @closed = false
      @eof = false
      @failures = {}
      @members = {}
      @handoff = { :pending => 0, :released => false }
    end

    def opened!; @opened = true; end
    def closed!; @closed = true; end

    def eof!
      @unannounced -= 1 if @unannounced > 0
      @eof = true
    end

    # Called immediately before the opendir request is sent.
    def requested!
      @requests += 1
    end

    # Called immediately before a readdir request is sent.
    def readdir_requested!
      @unannounced += 1
    end

    def page!(items)
      @unannounced -= 1 if @unannounced > 0
      @pages += 1
      items.each do |item|
        @members[item.token] ||= { :item => item, :status => :read, :delivered => false, :downloaded => false }
      end
    end

    def filtered!(item)
      record = @members[item.token]
      record[:status] = :filtered if record
    end

    def accepted!(item)
      record = @members[item.token]
      record[:status] = :accepted if record
    end

    def delivered!(item)
      record = @members[item.token]
      return false unless record && record[:status] == :accepted
      return false if record[:delivered]
      record[:delivered] = true
      true
    end

    def downloaded!(item)
      record = @members[item.token]
      return false unless record && record[:status] == :accepted
      return false if record[:downloaded]
      record[:downloaded] = true
      @handoff[:pending] -= 1 if @handoff[:pending] > 0
      true
    end

    def failed!(code)
      @unannounced -= 1 if @unannounced > 0
      @failures[code] = @failures.fetch(code, 0) + 1
    end

    def members
      @members
    end

    def handoff
      @handoff
    end

    # Called when an approved member is handed to the caller (or queued for
    # a download). It stays pending until its download is opened or the read
    # is released.
    def hand_on!
      @handoff[:pending] += 1
    end

    # Ends the handoff: accepted members that were handed over but never
    # downloaded (for example a plain enumeration) no longer keep the read
    # pending.
    def released!
      @handoff[:released] = true
      @handoff[:pending] = 0
    end

    def requests; @requests; end
    def pages; @pages; end
    def unannounced; @unannounced; end
    def failures; @failures; end
    def opened?; @opened; end
    def closed?; @closed; end
    def eof?; @eof; end
  end

  # A receipt for one download that actually opened its member through the
  # same read. It carries no member name, only the read-derived token.
  class DownloadReceipt
    attr_reader :remote, :path, :token, :opened

    def initialize(item)
      @remote = item.remote
      @path = item.path
      @token = item.token
      @opened = true
    end

    def to_h
      { :remote => remote, :path => path, :token => token, :opened => opened }
    end
  end

  # The frozen evidence for one directory read.
  #
  # Its coverage answer does not depend on how many members were handed to
  # the caller: it depends on whether the server reported the end of the
  # directory and whether every readdir that was asked for has been
  # answered.
  class DirectoryReport
    attr_reader :path

    def initialize(read, downloads)
      @path = read.path
      @requests = read.requests
      @pages = read.pages
      @unannounced = read.unannounced
      @opened = read.opened?
      @closed = read.closed?
      @eof = read.eof?
      @failures = read.failures.dup
      handoff = read.handoff
      @pending = handoff[:pending]
      @released = handoff[:released]

      @members = read.members.values.map do |record|
        item = record[:item]
        {
          :token => item.token,
          :status => record[:status],
          :delivered => record[:delivered],
          :downloaded => record[:downloaded]
        }
      end
      @members.sort_by! { |member| member[:token] }

      @downloads = downloads.select do |receipt|
        @members.any? { |member| member[:token] == receipt.token }
      end
      @counts = {
        :read => @members.size,
        :accepted => @members.count { |member| member[:status] == :accepted },
        :filtered => @members.count { |member| member[:status] == :filtered },
        :delivered => @members.count { |member| member[:delivered] },
        :downloaded => @members.count { |member| member[:downloaded] }
      }
      @unread = !@eof || @unannounced > 0 || @failures.any?
      @awaiting = !@released
    end

    def requests; @requests; end
    def pages; @pages; end
    def unannounced; @unannounced; end
    def opened?; @opened; end
    def closed?; @closed; end
    def eof?; @eof; end
    def failures; @failures; end
    def members; @members; end
    def downloads; @downloads; end
    def counts; @counts; end
    def released?; @released; end

    # Accepted members that were handed over but whose download has not
    # opened yet. A receipt taken now cannot claim they were downloaded.
    def pending; @pending; end

    # True when the server never reported the end of this directory, or a
    # readdir was still unanswered: members may exist that were never asked
    # for and cannot be named.
    def unread?
      @unread
    end

    # True while the caller is still consuming this read. A receipt taken
    # from inside the iteration must not claim coverage is complete yet.
    def awaiting?
      @awaiting
    end

    # +:complete+ only when the server reported EOF and the read released
    # everything it accepted. A caller that stopped early leaves the server's
    # listing unfinished and is reported as +:partial+.
    def coverage
      return :partial if @unread
      return :pending if @awaiting
      :complete
    end

    def to_h
      {
        :path => @path,
        :coverage => coverage,
        :unread => @unread,
        :awaiting => @awaiting,
        :requests => @requests,
        :pages => @pages,
        :unannounced => @unannounced,
        :opened => @opened,
        :closed => @closed,
        :eof => @eof,
        :pending => @pending,
        :failures => @failures,
        :counts => @counts,
        :members => @members,
        :downloads => @downloads.map { |receipt| receipt.to_h }
      }
    end
  end

  # The receipt handed back to the auditor. It summarizes the reads this
  # observer saw and the downloads that actually opened a member through one
  # of them.
  class Receipt
    attr_reader :directories, :downloads

    def initialize(directories, downloads)
      @directories = directories
      @downloads = downloads
    end

    def directory(path)
      @directories.find { |report| report.path == path }
    end

    def to_h
      {
        :directories => @directories.map { |report| report.to_h },
        :downloads => @downloads.map { |receipt| receipt.to_h }
      }
    end
  end

  # Collects reads and accepted downloads. It wraps the same opendir/readdir
  # calls the directory iteration already makes; applying its rule only
  # changes which read entries are handed to the caller.
  #
  #   observer = Net::SFTP::Operations::Dir::Observer.new do |entry|
  #     approved.include?(entry.name)
  #   end
  #
  # With no rule every read entry is visible, which is the default.
  class Observer
    def initialize(&rule)
      @rule = rule
      @salt = SecureRandom.hex(16)
      @reads = {}
      @accepted = {}
      @downloads = []
    end

    # The secret mixed into member tokens; not part of the receipt.
    def salt
      @salt
    end

    def allow(&rule)
      @rule = rule
      self
    end

    def permitted?(entry)
      @rule ? @rule.call(entry) : true
    end

    def reset
      @reads.clear
      @accepted.clear
      @downloads.clear
      self
    end

    def accepted(remote)
      @accepted[remote]
    end

    # An entry filtered by the rule must not be handed out even by a later
    # download: the directory read already decided it was not visible.
    def visible?(remote)
      item = @accepted[remote]
      item && item.remote == remote
    end

    # Called by Operations::Dir around its protocol calls.
    def opendir_requested(path)
      read_for(path).requested!
    end

    def opened(path)
      read_for(path).opened!
    end

    def readdir_requested(path)
      read_for(path).readdir_requested!
    end

    def page(path, items)
      read_for(path).page!(items)
    end

    def classify(path, items)
      items.each do |item|
        if permitted?(item.entry)
          read_for(path).accepted!(item)
          @accepted[item.remote] = item
        else
          read_for(path).filtered!(item)
        end
      end
    end

    def delivered(item)
      read = read_for(item.path)
      return unless read.delivered!(item)
      read.hand_on!
    end

    def eof(path)
      read_for(path).eof!
    end

    def failed(path, code)
      read_for(path).failed!(code)
    end

    def closed(path)
      read_for(path).closed!
    end

    # Called by Operations::Dir when it has finished iterating the
    # directory: no further member of this read will be handed to the
    # caller.
    def released(path)
      read_for(path).released!
    end

    # Called by Operations::Download once a remote file was actually opened.
    # A path that was not accepted through this observer's read gets no
    # receipt, so a download of a filtered member cannot borrow one.
    def downloaded(remote)
      item = @accepted[remote]
      read = item && @reads[item.path]
      return nil unless read && read.members.key?(item.token)
      return nil unless read.downloaded!(item)
      receipt = DownloadReceipt.new(item)
      @downloads << receipt
      receipt
    end

    def receipt
      Receipt.new(
        @reads.values.map { |read| DirectoryReport.new(read, @downloads) },
        @downloads.dup
      )
    end

    private

      def read_for(path)
        @reads[path] ||= Read.new(path)
      end
  end
end; end; end; end
