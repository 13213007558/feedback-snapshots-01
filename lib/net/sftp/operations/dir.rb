require 'net/ssh/loggable'
require 'net/sftp/operations/dir/evidence'

module Net; module SFTP; module Operations

  # A convenience class for working with remote directories. It provides methods
  # for searching and enumerating directory entries, similarly to the standard
  # ::Dir class.
  #
  #   sftp.dir.foreach("/remote/path") do |entry|
  #     puts entry.name
  #   end
  #
  #   p sftp.dir.entries("/remote/path").map { |e| e.name }
  #
  #   sftp.dir.glob("/remote/path", "**/*.rb") do |entry|
  #     puts entry.name
  #   end
  #
  # Without a block, #foreach returns an enumerator, so an early stop can be
  # expressed with #first or #take:
  #
  #   names = sftp.dir.foreach("/remote/path").first(3).map(&:name)
  #
  # == Coverage receipts
  #
  # An optional observer can be given to #foreach or #entries. It applies a
  # visibility rule and records what the server actually returned through the
  # same opendir/readdir calls, so a caller that stops early and a caller that
  # filters every page can be told apart even when they hand back the same
  # number of entries:
  #
  #   observer = Net::SFTP::Operations::Dir::Observer.new do |entry|
  #     approved.include?(entry.name)
  #   end
  #
  #   sftp.dir.foreach("/remote/path", :observer => observer) do |entry|
  #     break if enough?(entry)
  #   end
  #
  #   report = observer.receipt.directory("/remote/path")
  #   report.coverage # => :partial (the server never reached EOF)
  #   report.counts   # read/accepted/filtered/delivered/downloaded
  #
  # Members of a page that was read and filtered by the rule, members the
  # server was asked for but has not answered yet, and members that actually
  # reached a download are reported separately. Tokens are salted digests of
  # the directory path and the member's name, so the same display name in
  # another directory is not mistaken for the same member and a receipt
  # exposes no name and cannot be used to test a guessed one.
  #
  # Operations::Download accepts the same observer (see the +observer+ option
  # of Session#download): it refuses a single remote file the rule filtered,
  # and writes a DownloadReceipt only for a member accepted through that
  # observer's read whose remote file was actually opened.
  class Dir
    # The optional coverage observer for directory reads, and the receipt it
    # produces. See the class documentation above for usage.
    Observer = DirEvidence::Observer
    Receipt = DirEvidence::Receipt
    DownloadReceipt = DirEvidence::DownloadReceipt

    # The SFTP session object that drives this directory factory.
    attr_reader :sftp

    # Create a new instance on top of the given SFTP session instance.
    def initialize(sftp)
      @sftp = sftp
    end

    # Calls the block once for each entry in the named directory on the
    # remote server. Yields a Name object to the block, rather than merely
    # the name of the entry.
    #
    # If options contains an :observer, every page is still read from the
    # server but only entries approved by the observer's rule are yielded to
    # the caller. Returning from the block early abandons the remaining pages
    # of that listing, and the observer's receipt records that the directory
    # was not read to EOF.
    def foreach(path, options={}, &block)
      observer = options[:observer]
      return with_early_stop(enumerate(path, options), &block) unless observer

      handle = nil
      observer.opendir_requested(path)
      handle = sftp.opendir!(path)
      observer.opened(path)

      begin
        while entries = read_page(path, handle, observer)
          page_items(path, entries, observer).each do |item|
            next unless observer.permitted?(item.entry)
            observer.delivered(item)
            yield item.entry
          end
        end
        observer.eof(path)
      ensure
        observer.released(path)
      end
      return nil
    ensure
      begin
        observer.closed(path) if handle
      ensure
        sftp.close!(handle) if handle
      end
    end

    # Returns an array of Name objects representing the items in the given
    # remote directory, +path+.
    def entries(path, options={})
      results = []
      foreach(path, options) { |entry| results << entry }
      results
    end

    # Works as ::Dir.glob, matching (possibly recursively) all directory
    # entries under +path+ against +pattern+. If a block is given, matches
    # will be yielded to the block as they are found; otherwise, they will
    # be returned in an array when the method finishes.
    #
    # Because working over an SFTP connection is always going to be slower than
    # working purely locally, don't expect this method to perform with the
    # same level of alacrity that ::Dir.glob does; it will work best for
    # shallow directory hierarchies with relatively few directories, though
    # it should be able to handle modest numbers of files in each directory.
    #
    # An :observer option is passed on to #entries for every directory read.
    def glob(path, pattern, flags=0, options={})
      flags |= ::File::FNM_PATHNAME
      path = path.chop if path.end_with?('/') && path != '/'
      recursive = !pattern.is_a?(String) || pattern.include?('/')

      results = [] unless block_given?
      queue = entries(path, options).reject { |e| %w(. ..).include?(e.name) }
      while queue.any?
        entry = queue.shift

        if recursive && entry.directory? && !%w(. ..).include?(::File.basename(entry.name))
          queue.concat(entries("#{path}/#{entry.name}", options).map do |e|
            e.name = "#{entry.name}/#{e.name}"
            e
          end)
        end

        if ::File.fnmatch(pattern, entry.name, flags)
          if block_given?
            yield entry
          else
            results << entry
          end
        end
      end

      return results unless block_given?
    end

    # Identical to calling #glob with a +flags+ parameter of 0 and no block.
    # Simply returns the matched entries as an array.
    def [](path, pattern)
      glob(path, pattern, 0)
    end

    private

      # Enumerator form, so an early stop can be expressed with #first or
      # #take. The ensure block still closes the remote handle when the
      # enumerator is abandoned.
      def enumerate(path, _options)
        Enumerator.new do |yielder|
          handle = sftp.opendir!(path)
          begin
            while entries = sftp.readdir!(handle)
              entries.each { |entry| yielder << entry }
            end
          ensure
            sftp.close!(handle) if handle
          end
        end
      end

      def with_early_stop(enumerator, &block)
        return enumerator unless block
        enumerator.each(&block)
        nil
      end

      # Reads one page. The observer records the readdir as requested before
      # the request is sent and as answered once it returns, so a receipt
      # taken while the reply is in flight reports it as unannounced. A
      # status error is noted and re-raised, so the caller's behaviour does
      # not change but the receipt can show that a page failed.
      def read_page(path, handle, observer)
        observer.readdir_requested(path) if observer
        sftp.readdir!(handle)
      rescue Net::SFTP::StatusException => error
        observer.failed(path, error.code) if observer
        raise
      end

      # Records a page as read and classifies every entry. Pages are recorded
      # as a whole, so an entry filtered by the rule is still counted even if
      # the caller never reaches it.
      def page_items(path, entries, observer)
        items = entries.each_with_index.map do |entry, index|
          DirEvidence::Item.new(path, index, entry, observer.salt)
        end
        observer.page(path, items)
        observer.classify(path, items)
        items
      end
  end

end; end; end
