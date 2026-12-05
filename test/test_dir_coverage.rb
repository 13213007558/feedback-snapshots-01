require 'common'
require 'net/sftp'
require 'stringio'

# The optional coverage observer for directory reads. Two similarly named
# directories, each served in two controllable pages, are read once with an
# early stop and once to the end; each hands the auditor the same number of
# entries, but the receipt must say different things about what was covered.
class DirCoverageTest < Net::SFTP::TestCase
  Entry = Net::SFTP::Protocol::V01::Name
  ALPHA = "/audit/alpha"
  ALPINE = "/audit/alpine"

  def setup
    @observer = Net::SFTP::Operations::Dir::Observer.new { |entry| approved?(entry.name) }
  end

  def test_early_stop_and_full_scan_return_the_same_number_with_different_coverage
    early = read_until_enough(ALPHA, shared_pages, 1)
    full = read_until_enough(ALPINE, shared_pages, nil)

    assert_equal early.size, full.size, "the auditor must receive the same number"
    assert_equal %w(the-kept-one), early
    assert_equal %w(the-kept-one), full

    early_report = @observer.receipt.directory(ALPHA)
    full_report = @observer.receipt.directory(ALPINE)

    assert_equal :partial, early_report.coverage
    refute early_report.eof?
    assert_equal 1, early_report.pages

    assert_equal :complete, full_report.coverage
    assert full_report.eof?
    assert_equal 2, full_report.pages
    assert_equal 0, full_report.unannounced
  end

  def test_the_two_reads_differ_in_actual_opendir_readdir_and_close_calls
    early_session = ScriptedDirSession.new(shared_pages)
    read_until_enough(ALPHA, early_session, 1)

    full_session = ScriptedDirSession.new(shared_pages)
    read_until_enough(ALPINE, full_session, nil)

    assert_equal [[:opendir, ALPHA],
                  [:readdir, "dir1:#{ALPHA}", %w(the-kept-one withheld-1)],
                  [:close, "dir1:#{ALPHA}"]],
                 early_session.calls

    assert_equal [[:opendir, ALPINE],
                  [:readdir, "dir1:#{ALPINE}", %w(the-kept-one withheld-1)],
                  [:readdir, "dir1:#{ALPINE}", %w(withheld-1 withheld-2)],
                  [:readdir, "dir1:#{ALPINE}", nil],
                  [:close, "dir1:#{ALPINE}"]],
                 full_session.calls
  end

  def test_a_receipt_taken_while_the_read_is_still_open_is_pending
    session = ScriptedDirSession.new(shared_pages)
    report = nil
    Net::SFTP::Operations::Dir.new(session).foreach(ALPHA, :observer => @observer) do |entry|
      report = @observer.receipt.directory(ALPHA)
    end

    refute_same @observer.receipt.directory(ALPHA), report
    assert_equal :partial, report.coverage
    assert report.awaiting?
    refute report.eof?
    assert_equal :complete, @observer.receipt.directory(ALPHA).coverage
  end

  def test_a_failed_readdir_page_is_not_reported_as_complete
    session = ScriptedDirSession.new(shared_pages)
    def session.readdir!(handle)
      if @pages.length == 1
        @calls << [:readdir, handle, :failed]
        raise Net::SFTP::StatusException.new(Struct.new(:code, :message).new(4, "I/O error"))
      end
      super
    end

    begin
      Net::SFTP::Operations::Dir.new(session).foreach(ALPINE, :observer => @observer) { |entry| }
    rescue Net::SFTP::StatusException
    end

    report = @observer.receipt.directory(ALPINE)
    assert_equal :partial, report.coverage
    assert_equal({ 4 => 1 }, report.failures)
    refute report.eof?
  end

  def test_members_in_pages_never_asked_for_are_not_counted_or_named
    read_until_enough(ALPHA, shared_pages, 1)

    report = @observer.receipt.directory(ALPHA)
    assert_equal 2, report.counts[:read], "only the first page was read"
    assert_equal 0, report.unannounced, "no second readdir was ever requested"
    assert_equal %i(accepted filtered), report.members.map { |member| member[:status] }.sort
    refute report.eof?
  end

  def test_filtered_members_of_a_read_page_are_separate_from_accepted_ones
    read_until_enough(ALPINE, shared_pages, nil)

    report = @observer.receipt.directory(ALPINE)
    assert_equal({ :read => 3, :accepted => 1, :filtered => 2,
                   :delivered => 1, :downloaded => 0 }, report.counts)
  end

  def test_same_display_name_in_two_directories_gets_distinct_tokens
    read_until_enough(ALPHA, shared_pages, nil)
    read_until_enough(ALPINE, shared_pages, nil)

    alpha = @observer.receipt.directory(ALPHA).members
    alpine = @observer.receipt.directory(ALPINE).members

    refute_equal alpha.map { |m| m[:token] }, alpine.map { |m| m[:token] }
  end

  def test_receipt_exposes_no_name_the_rule_filtered
    read_until_enough(ALPINE, shared_pages, nil)

    inspected = @observer.receipt.to_h.inspect
    refute_match(/withheld/, inspected)
  end

  def test_tokens_are_salted_per_observer_so_guesses_cannot_be_confirmed
    other = Net::SFTP::Operations::Dir::Observer.new { |entry| approved?(entry.name) }
    shared_pages_only = [[entry("withheld-1")], nil]

    read_until_enough(ALPINE, shared_pages_only, nil)
    Net::SFTP::Operations::Dir.new(ScriptedDirSession.new(shared_pages_only)).foreach(ALPINE, :observer => other)

    mine = @observer.receipt.directory(ALPINE).members.map { |m| m[:token] }
    theirs = other.receipt.directory(ALPINE).members.map { |m| m[:token] }
    refute_equal mine, theirs
  end

  def test_a_download_is_recorded_only_for_a_member_accepted_by_this_read
    read_until_enough(ALPINE, shared_pages, nil)

    receipt = @observer.downloaded("#{ALPINE}/the-kept-one")
    refute_nil receipt
    assert_equal "#{ALPINE}/the-kept-one", receipt.remote
    assert_equal ALPINE, receipt.path
    assert_equal true, receipt.opened

    assert_equal [receipt.token], @observer.receipt.directory(ALPINE).downloads.map(&:token)

    assert_nil @observer.downloaded("#{ALPINE}/withheld-1")
  end

  def test_download_over_a_real_session_records_a_receipt_once_opened
    observer = Net::SFTP::Operations::Dir::Observer.new { |entry| entry.name == "the-kept-one" }
    local = StringIO.new

    expect_sftp_session :server_version => 3 do |channel|
      channel.sends_packet(FXP_OPENDIR, :long, 0, :string, ALPINE)
      channel.gets_packet(FXP_HANDLE, :long, 0, :string, "dir1")
      channel.sends_packet(FXP_READDIR, :long, 1, :string, "dir1")
      channel.gets_packet(FXP_NAME, :long, 1, :long, 2,
        :string, "the-kept-one", :string, "-rw-rw-r--  1 bob bob   9 Aug  1 the-kept-one", :long, 0x04, :long, 0100644,
        :string, "withheld-1",  :string, "-rw-rw-r--  1 bob bob   9 Aug  1 withheld-1",  :long, 0x04, :long, 0100644)
      channel.sends_packet(FXP_READDIR, :long, 2, :string, "dir1")
      channel.gets_packet(FXP_STATUS, :long, 2, :long, 1)
      channel.sends_packet(FXP_CLOSE, :long, 3, :string, "dir1")
      channel.gets_packet(FXP_STATUS, :long, 3, :long, 0)

      channel.sends_packet(FXP_OPEN, :long, 4, :string, "#{ALPINE}/the-kept-one", :long, 0x01, :long, 0)
      channel.gets_packet(FXP_HANDLE, :long, 4, :string, "handle")
      channel.sends_packet(FXP_READ, :long, 5, :string, "handle", :int64, 0, :long, 32_768)
      channel.gets_packet(FXP_DATA, :long, 5, :string, "123456789")
      channel.sends_packet(FXP_READ, :long, 6, :string, "handle", :int64, 9, :long, 32_768 - 9)
      channel.sends_packet(FXP_READ, :long, 7, :string, "handle", :int64, 32_768, :long, 32_768)
      channel.gets_packet(FXP_STATUS, :long, 6, :long, 1)
      channel.gets_packet(FXP_STATUS, :long, 7, :long, 1)
      channel.sends_packet(FXP_CLOSE, :long, 8, :string, "handle")
      channel.gets_packet(FXP_STATUS, :long, 8, :long, 0)
    end

    assert_scripted do
      sftp.connect!
      sftp.dir.foreach(ALPINE, :observer => observer) { |entry| }
      sftp.download("#{ALPINE}/the-kept-one", local, :observer => observer)
      sftp.loop
    end

    assert_equal "123456789", local.string
    receipts = observer.receipt.downloads
    assert_equal 1, receipts.size
    assert_equal "#{ALPINE}/the-kept-one", receipts.first.remote
    assert_equal true, receipts.first.opened

    report = observer.receipt.directory(ALPINE)
    assert_equal :complete, report.coverage
    assert_equal 1, report.counts[:downloaded]
    assert_equal 1, report.counts[:filtered]
    assert_equal receipts.first.token, report.downloads.first.token
  end

  def test_download_of_a_filtered_member_over_a_real_session_is_refused
    observer = Net::SFTP::Operations::Dir::Observer.new { |entry| entry.name == "the-kept-one" }
    local = StringIO.new

    expect_sftp_session :server_version => 3 do |channel|
      channel.sends_packet(FXP_OPENDIR, :long, 0, :string, ALPINE)
      channel.gets_packet(FXP_HANDLE, :long, 0, :string, "dir1")
      channel.sends_packet(FXP_READDIR, :long, 1, :string, "dir1")
      channel.gets_packet(FXP_NAME, :long, 1, :long, 2,
        :string, "the-kept-one", :string, "-rw-rw-r--  1 bob bob   9 Aug  1 the-kept-one", :long, 0x04, :long, 0100644,
        :string, "withheld-1",  :string, "-rw-rw-r--  1 bob bob   9 Aug  1 withheld-1",  :long, 0x04, :long, 0100644)
      channel.sends_packet(FXP_READDIR, :long, 2, :string, "dir1")
      channel.gets_packet(FXP_STATUS, :long, 2, :long, 1)
      channel.sends_packet(FXP_CLOSE, :long, 3, :string, "dir1")
      channel.gets_packet(FXP_STATUS, :long, 3, :long, 0)
    end

    error = nil
    assert_scripted do
      sftp.connect!
      sftp.dir.foreach(ALPINE, :observer => observer) { |entry| }
      error = assert_raises(Net::SFTP::Exception) do
        sftp.download("#{ALPINE}/withheld-1", local, :observer => observer)
      end
    end

    assert_match(/not visible/, error.message)
    assert_equal "", local.string
    assert_equal [], observer.receipt.downloads
    assert_equal 1, observer.receipt.directory(ALPINE).counts[:filtered]
  end

  private

    def approved?(name)
      name == "the-kept-one"
    end

    # Two pages plus EOF. The page names are the same for both directories,
    # so a report keyed only on display names would be ambiguous.
    def shared_pages
      [
        [entry("the-kept-one"), entry("withheld-1")],
        [entry("withheld-1"), entry("withheld-2")],
        nil
      ]
    end

    def read_until_enough(path, pages_or_session, enough)
      session = pages_or_session.respond_to?(:readdir!) ? pages_or_session :
                ScriptedDirSession.new(pages_or_session)
      list = []
      Net::SFTP::Operations::Dir.new(session).foreach(path, :observer => @observer) do |entry|
        list << entry.name
        break if enough && list.size >= enough
      end
      list
    end

    def entry(name)
      Entry.new(name, "longname for #{name}",
        Net::SFTP::Protocol::V01::Attributes.new(:permissions => 0100644, :size => 3))
    end

    # A stand-in Session that answers opendir/readdir/close from a fixed
    # page list and records every protocol call.
    class ScriptedDirSession
      attr_reader :calls

      def initialize(pages)
        @pages = pages
        @calls = []
        @open = 0
      end

      def logger; nil; end

      def opendir!(path)
        @calls << [:opendir, path]
        @open += 1
        "dir#{@open}:#{path}"
      end

      def readdir!(handle)
        page = @pages.shift
        @calls << [:readdir, handle, page && page.map { |item| item.name }]
        page
      end

      def close!(handle)
        @calls << [:close, handle]
      end
    end
end
