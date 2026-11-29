# frozen_string_literal: false
require "test/unit"
require_relative "utils.rb"
require "webrick"
require "stringio"
require "tmpdir"

class WEBrick::TestFileHandler < Test::Unit::TestCase
  def teardown
    WEBrick::Utils::TimeoutHandler.terminate
    super
  end

  def default_file_handler(filename)
    klass = WEBrick::HTTPServlet::DefaultFileHandler
    klass.new(WEBrick::Config::HTTP, filename)
  end

  def windows?
    File.directory?("\\")
  end

  def get_res_body(res)
    sio = StringIO.new
    sio.binmode
    res.send_body(sio)
    sio.string
  end

  def make_range_request(range_spec)
    msg = <<~HTTP.gsub("\n", "\r\n")
      GET / HTTP/1.0
      Range: #{range_spec}

    HTTP
    return StringIO.new(msg)
  end

  def make_range_response(file, range_spec)
    req = WEBrick::HTTPRequest.new(WEBrick::Config::HTTP)
    req.parse(make_range_request(range_spec))
    res = WEBrick::HTTPResponse.new(WEBrick::Config::HTTP)
    size = File.size(file)
    handler = default_file_handler(file)
    handler.make_partial_content(req, res, file, size)
    return res
  end

  def make_request(method, path = "/", headers = {})
    lines = ["#{method} #{path} HTTP/1.1", "Host: example.test"]
    headers.each {|name, value| lines << "#{name}: #{value}" }
    msg = lines.join("\r\n") << "\r\n\r\n"
    req = WEBrick::HTTPRequest.new(WEBrick::Config::HTTP)
    req.parse(StringIO.new(msg))
    req
  end

  def serve_in_process(server, method, path, headers = {}, viewer: nil)
    req = make_request(method, path, headers)
    req.attributes[:viewer] = viewer if viewer
    res = WEBrick::HTTPResponse.new(server.config)
    res.request_method = req.request_method
    res.request_uri = req.request_uri
    res.request_http_version = req.http_version
    res.keep_alive = false
    begin
      server.service(req, res)
    rescue WEBrick::HTTPStatus::Status => ex
      res.set_error(ex)
    end
    res.setup_header
    [res, get_res_body(res)]
  end

  def listing_links(body)
    body.scan(/<TD class="name"><A HREF="([^"]+)"/).flatten
  end

  def content_links(body)
    listing_links(body).reject {|href| href == ".." || href.start_with?("?") }
  end

  def listing_rows(body)
    body.scan(/<TR><TD class="name">.*?<\/TR>/m)
  end

  def classification_server(root, classification, viewer = :public)
    logger = WEBrick::Log.new(TestWEBrick::NullWriter, WEBrick::BasicLog::WARN)
    server = WEBrick::HTTPServer.new(
      :Port => 0, :DoNotListen => true, :Logger => logger, :AccessLog => []
    )
    server.mount("/", WEBrick::HTTPServlet::FileHandler, root,
                 :FancyIndexing => true,
                 :Classification => classification,
                 :Viewer => lambda {|req| req.attributes[:viewer] || viewer })
    server
  end

  def test_classification_public_and_internal_views
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "handbook.txt"), "public handbook")
      File.write(File.join(dir, "budget.txt"), "internal budget")
      File.write(File.join(dir, "launch.txt"), "staged launch")

      classification = {
        "handbook.txt" => :public,
        "budget.txt" => :internal,
        "launch.txt" => { :level => :public, :published => false },
      }
      server = classification_server(dir, classification)
      begin
        res, body = serve_in_process(server, "GET", "/", viewer: :public)
        assert_equal("200", res.status.to_s)
        assert_equal([], content_links(body) - ["handbook.txt"])
        assert_equal(["handbook.txt"], content_links(body))
        assert_equal(2, listing_rows(body).size) # Parent Directory, handbook.txt
        assert_not_match(/budget|launch/, body)

        res, body = serve_in_process(server, "GET", "/", viewer: :internal)
        assert_equal("200", res.status.to_s)
        assert_equal(["budget.txt", "handbook.txt", "launch.txt"], content_links(body).sort)
        assert_equal(4, listing_rows(body).size) # Parent Directory + 3 entries

        res, body = serve_in_process(server, "GET", "/handbook.txt", viewer: :public)
        assert_equal("200", res.status.to_s)
        assert_equal("public handbook", body)

        res, body = serve_in_process(server, "GET", "/budget.txt", viewer: :public)
        assert_equal("404", res.status.to_s)
        assert_not_match(/internal budget/, body)

        res, body = serve_in_process(server, "HEAD", "/budget.txt", viewer: :public)
        assert_equal("404", res.status.to_s)
        assert_equal("", body)

        res, body = serve_in_process(server, "GET", "/budget.txt", viewer: :internal)
        assert_equal("200", res.status.to_s)
        assert_equal("internal budget", body)

        res, body = serve_in_process(server, "GET", "/launch.txt", viewer: :public)
        assert_equal("404", res.status.to_s)
        assert_not_match(/staged launch/, body)

        res, body = serve_in_process(server, "GET", "/launch.txt", viewer: :internal)
        assert_equal("200", res.status.to_s)
        assert_equal("staged launch", body)
      ensure
        server.shutdown
      end
    end
  end

  def test_classification_unlisted_new_entries_stay_internal
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "published.txt"), "published")
      server = classification_server(dir, { "published.txt" => :public })
      begin
        # Simulates an entry created after the classification map was built.
        File.write(File.join(dir, "late.txt"), "late arrival")

        res, body = serve_in_process(server, "GET", "/", viewer: :public)
        assert_equal("200", res.status.to_s)
        assert_equal(["published.txt"], content_links(body))
        assert_not_match(/late\.txt/, body)
        assert_equal(2, listing_rows(body).size)

        res, body = serve_in_process(server, "GET", "/late.txt", viewer: :public)
        assert_equal("404", res.status.to_s)
        assert_not_match(/late arrival/, body)

        res, body = serve_in_process(server, "GET", "/late.txt", viewer: :internal)
        assert_equal("200", res.status.to_s)
        assert_equal("late arrival", body)

        res, body = serve_in_process(server, "GET", "/", viewer: :internal)
        assert_equal("200", res.status.to_s)
        assert_equal(["late.txt", "published.txt"], content_links(body).sort)
      ensure
        server.shutdown
      end
    end
  end

  def test_classification_public_time_order_does_not_reveal_hidden_entries
    Dir.mktmpdir do |dir|
      visible = File.join(dir, "visible")
      Dir.mkdir(visible)
      old = Time.local(2020, 1, 2, 3, 4, 5)
      recent = Time.local(2020, 6, 7, 8, 9, 10)
      File.write(File.join(visible, "alpha.txt"), "alpha")
      File.write(File.join(visible, "beta.txt"), "beta")
      File.utime(old, old, File.join(visible, "alpha.txt"))
      File.utime(recent, recent, File.join(visible, "beta.txt"))
      File.utime(old, old, visible)

      classification = {
        "visible" => :public,
        "visible/alpha.txt" => :public,
        "visible/beta.txt" => :public,
      }
      server = classification_server(dir, classification)
      begin
        res, before = serve_in_process(server, "GET", "/?M=D", viewer: :public)
        assert_equal("200", res.status.to_s)
        assert_equal(["visible/"], content_links(before))
        visible_row = listing_rows(before).find {|row| row.include?("visible/") }
        assert_not_nil(visible_row)
        assert_match(/2020\/06\/07 08:09/, visible_row)

        res, before_inner = serve_in_process(server, "GET", "/visible/?M=D", viewer: :public)
        assert_equal("200", res.status.to_s)
        assert_equal(["beta.txt", "alpha.txt"], content_links(before_inner))

        # A private file is appended with the newest timestamp.
        hidden = File.join(visible, "delta-internal.txt")
        File.write(hidden, "hidden delta")
        newest = Time.local(2026, 11, 29, 12, 0, 0)
        File.utime(newest, newest, hidden)
        File.utime(newest, newest, visible)

        res, after = serve_in_process(server, "GET", "/?M=D", viewer: :public)
        assert_equal("200", res.status.to_s)
        assert_equal(["visible/"], content_links(after))
        assert_equal(listing_rows(before), listing_rows(after))
        visible_row = listing_rows(after).find {|row| row.include?("visible/") }
        assert_not_nil(visible_row)
        assert_match(/2020\/06\/07 08:09/, visible_row)
        assert_not_match(/delta-internal/, after)

        res, after_inner = serve_in_process(server, "GET", "/visible/?M=D", viewer: :public)
        assert_equal("200", res.status.to_s)
        assert_equal(["beta.txt", "alpha.txt"], content_links(after_inner))
        assert_not_match(/delta-internal/, after_inner)
        assert_equal(["2020/06/07 08:09", "2020/01/02 03:04"],
                     listing_rows(after_inner)[1..-1].map {|row|
                       row[/<TD class="mtime">([^<]*)<\/TD>/, 1]
                     })

        res, internal = serve_in_process(server, "GET", "/visible/?M=D", viewer: :internal)
        assert_equal("200", res.status.to_s)
        assert_equal(["delta-internal.txt", "beta.txt", "alpha.txt"], content_links(internal))
        assert_match(/2026\/11\/29 12:00/, listing_rows(internal)[1])
      ensure
        server.shutdown
      end
    end
  end

  def test_classification_hidden_index_file_falls_back_to_listing
    Dir.mktmpdir do |dir|
      docs = File.join(dir, "docs")
      Dir.mkdir(docs)
      File.write(File.join(docs, "index.html"), "internal index")
      File.write(File.join(docs, "guide.txt"), "public guide")

      classification = {
        "docs" => :public,
        "docs/index.html" => :internal,
        "docs/guide.txt" => :public,
      }
      logger = WEBrick::Log.new(TestWEBrick::NullWriter, WEBrick::BasicLog::WARN)
      server = WEBrick::HTTPServer.new(
        :Port => 0, :DoNotListen => true, :Logger => logger, :AccessLog => [],
        :DirectoryIndex => ["index.html"]
      )
      server.mount("/", WEBrick::HTTPServlet::FileHandler, dir,
                   :FancyIndexing => true,
                   :Classification => classification,
                   :Viewer => lambda {|req| req.attributes[:viewer] || :public })
      begin
        res, body = serve_in_process(server, "GET", "/docs/", viewer: :public)
        assert_equal("200", res.status.to_s)
        assert_not_match(/internal index/, body)
        assert_equal(["guide.txt"], content_links(body))

        res, body = serve_in_process(server, "GET", "/docs/", viewer: :internal)
        assert_equal("200", res.status.to_s)
        assert_equal("internal index", body)

        res, body = serve_in_process(server, "GET", "/docs/index.html", viewer: :public)
        assert_equal("404", res.status.to_s)
        assert_not_match(/internal index/, body)
      ensure
        server.shutdown
      end
    end
  end

  def test_classification_callable_and_release_time
    Dir.mktmpdir do |dir|
      File.write(File.join(dir, "released.txt"), "released")
      File.write(File.join(dir, "scheduled.txt"), "scheduled body")
      File.write(File.join(dir, "restricted.txt"), "restricted")

      future = Time.now + 3600
      past = Time.now - 3600
      classification = lambda do |req, relative, stat|
        case relative
        when "released.txt"
          :public
        when "scheduled.txt"
          { :level => :public, :published_at => future }
        when "restricted.txt"
          { :level => :internal, :published_at => past }
        end
      end
      server = classification_server(dir, classification)
      begin
        res, body = serve_in_process(server, "GET", "/", viewer: :public)
        assert_equal("200", res.status.to_s)
        assert_equal(["released.txt"], content_links(body))

        res, body = serve_in_process(server, "GET", "/", viewer: :internal)
        assert_equal("200", res.status.to_s)
        assert_equal(["released.txt", "restricted.txt", "scheduled.txt"],
                     content_links(body).sort)

        res, body = serve_in_process(server, "GET", "/scheduled.txt", viewer: :public)
        assert_equal("404", res.status.to_s)
        refute_includes(body, "scheduled body")

        res, body = serve_in_process(server, "GET", "/scheduled.txt", viewer: :internal)
        assert_equal("200", res.status.to_s)
        assert_equal("scheduled body", body)
      ensure
        server.shutdown
      end
    end
  end

  def test_make_partial_content
    filename = __FILE__
    filesize = File.size(filename)

    res = make_range_response(filename, "bytes=#{filesize-100}-")
    assert_match(%r{^text/plain}, res["content-type"])
    assert_equal(100, get_res_body(res).size)

    res = make_range_response(filename, "bytes=-100")
    assert_match(%r{^text/plain}, res["content-type"])
    assert_equal(100, get_res_body(res).size)

    res = make_range_response(filename, "bytes=0-99")
    assert_match(%r{^text/plain}, res["content-type"])
    assert_equal(100, get_res_body(res).size)

    res = make_range_response(filename, "bytes=100-199")
    assert_match(%r{^text/plain}, res["content-type"])
    assert_equal(100, get_res_body(res).size)

    res = make_range_response(filename, "bytes=0-0")
    assert_match(%r{^text/plain}, res["content-type"])
    assert_equal(1, get_res_body(res).size)

    res = make_range_response(filename, "bytes=-1")
    assert_match(%r{^text/plain}, res["content-type"])
    assert_equal(1, get_res_body(res).size)

    res = make_range_response(filename, "bytes=0-0, -2")
    assert_match(%r{^multipart/byteranges}, res["content-type"])
    body = get_res_body(res)
    boundary = /; boundary=(.+)/.match(res['content-type'])[1]
    off = filesize - 2
    last = filesize - 1

    exp = "--#{boundary}\r\n" \
          "Content-Type: text/plain\r\n" \
          "Content-Range: bytes 0-0/#{filesize}\r\n" \
          "\r\n" \
          "#{File.read(__FILE__, 1)}\r\n" \
          "--#{boundary}\r\n" \
          "Content-Type: text/plain\r\n" \
          "Content-Range: bytes #{off}-#{last}/#{filesize}\r\n" \
          "\r\n" \
          "#{File.read(__FILE__, 2, off)}\r\n" \
          "--#{boundary}--\r\n"
    assert_equal exp, body
  end

  def test_filehandler
    config = { :DocumentRoot => File.dirname(__FILE__), }
    this_file = File.basename(__FILE__)
    filesize = File.size(__FILE__)
    this_data = File.binread(__FILE__)
    range = nil
    bug2593 = '[ruby-dev:40030]'

    TestWEBrick.start_httpserver(config) do |server, addr, port, log|
      begin
        server[:DocumentRootOptions][:NondisclosureName] = []
        http = Net::HTTP.new(addr, port)
        req = Net::HTTP::Get.new("/")
        http.request(req){|res|
          assert_equal("200", res.code, log.call)
          assert_equal("text/html", res.content_type, log.call)
          assert_match(/HREF="#{this_file}"/, res.body, log.call)
        }
        req = Net::HTTP::Get.new("/#{this_file}")
        http.request(req){|res|
          assert_equal("200", res.code, log.call)
          assert_equal("text/plain", res.content_type, log.call)
          assert_equal(this_data, res.body, log.call)
        }

        req = Net::HTTP::Get.new("/#{this_file}", "range"=>"bytes=#{filesize-100}-")
        http.request(req){|res|
          assert_equal("206", res.code, log.call)
          assert_equal("text/plain", res.content_type, log.call)
          assert_nothing_raised(bug2593) {range = res.content_range}
          assert_equal((filesize-100)..(filesize-1), range, log.call)
          assert_equal(this_data[-100..-1], res.body, log.call)
        }

        req = Net::HTTP::Get.new("/#{this_file}", "range"=>"bytes=-100")
        http.request(req){|res|
          assert_equal("206", res.code, log.call)
          assert_equal("text/plain", res.content_type, log.call)
          assert_nothing_raised(bug2593) {range = res.content_range}
          assert_equal((filesize-100)..(filesize-1), range, log.call)
          assert_equal(this_data[-100..-1], res.body, log.call)
        }

        req = Net::HTTP::Get.new("/#{this_file}", "range"=>"bytes=0-99")
        http.request(req){|res|
          assert_equal("206", res.code, log.call)
          assert_equal("text/plain", res.content_type, log.call)
          assert_nothing_raised(bug2593) {range = res.content_range}
          assert_equal(0..99, range, log.call)
          assert_equal(this_data[0..99], res.body, log.call)
        }

        req = Net::HTTP::Get.new("/#{this_file}", "range"=>"bytes=100-199")
        http.request(req){|res|
          assert_equal("206", res.code, log.call)
          assert_equal("text/plain", res.content_type, log.call)
          assert_nothing_raised(bug2593) {range = res.content_range}
          assert_equal(100..199, range, log.call)
          assert_equal(this_data[100..199], res.body, log.call)
        }

        req = Net::HTTP::Get.new("/#{this_file}", "range"=>"bytes=0-0")
        http.request(req){|res|
          assert_equal("206", res.code, log.call)
          assert_equal("text/plain", res.content_type, log.call)
          assert_nothing_raised(bug2593) {range = res.content_range}
          assert_equal(0..0, range, log.call)
          assert_equal(this_data[0..0], res.body, log.call)
        }

        req = Net::HTTP::Get.new("/#{this_file}", "range"=>"bytes=-1")
        http.request(req){|res|
          assert_equal("206", res.code, log.call)
          assert_equal("text/plain", res.content_type, log.call)
          assert_nothing_raised(bug2593) {range = res.content_range}
          assert_equal((filesize-1)..(filesize-1), range, log.call)
          assert_equal(this_data[-1, 1], res.body, log.call)
        }

        req = Net::HTTP::Get.new("/#{this_file}", "range"=>"bytes=0-0, -2")
        http.request(req){|res|
          assert_equal("206", res.code, log.call)
          assert_equal("multipart/byteranges", res.content_type, log.call)
        }
      ensure
        server[:DocumentRootOptions].delete :NondisclosureName
      end
    end
  end

  def test_non_disclosure_name
    config = { :DocumentRoot => File.dirname(__FILE__), }
    log_tester = lambda {|log, access_log|
      log = log.reject {|s| /ERROR '.*' not found\./ =~ s }
      log = log.reject {|s| /WARN  the request refers nondisclosure name/ =~ s }
      assert_equal([], log)
    }
    this_file = File.basename(__FILE__)
    TestWEBrick.start_httpserver(config, log_tester) do |server, addr, port, log|
      http = Net::HTTP.new(addr, port)
      doc_root_opts = server[:DocumentRootOptions]
      doc_root_opts[:NondisclosureName] = %w(.ht* *~ test_*)
      req = Net::HTTP::Get.new("/")
      http.request(req){|res|
        assert_equal("200", res.code, log.call)
        assert_equal("text/html", res.content_type, log.call)
        assert_no_match(/HREF="#{File.basename(__FILE__)}"/, res.body)
      }
      req = Net::HTTP::Get.new("/#{this_file}")
      http.request(req){|res|
        assert_equal("404", res.code, log.call)
      }
      doc_root_opts[:NondisclosureName] = %w(.ht* *~ TEST_*)
      http.request(req){|res|
        assert_equal("404", res.code, log.call)
      }
    end
  end

  def test_directory_traversal
    return if File.executable?(__FILE__) # skip on strange file system

    config = { :DocumentRoot => File.dirname(__FILE__), }
    log_tester = lambda {|log, access_log|
      log = log.reject {|s| /ERROR bad URI/ =~ s }
      log = log.reject {|s| /ERROR '.*' not found\./ =~ s }
      assert_equal([], log)
    }
    TestWEBrick.start_httpserver(config, log_tester) do |server, addr, port, log|
      http = Net::HTTP.new(addr, port)
      req = Net::HTTP::Get.new("/../../")
      http.request(req){|res| assert_equal("400", res.code, log.call) }
      req = Net::HTTP::Get.new("/..%5c../#{File.basename(__FILE__)}")
      http.request(req){|res| assert_equal(windows? ? "200" : "404", res.code, log.call) }
      req = Net::HTTP::Get.new("/..%5c..%5cruby.c")
      http.request(req){|res| assert_equal("404", res.code, log.call) }
    end
  end

  def test_unwise_in_path
    if windows?
      config = { :DocumentRoot => File.dirname(__FILE__), }
      TestWEBrick.start_httpserver(config) do |server, addr, port, log|
        http = Net::HTTP.new(addr, port)
        req = Net::HTTP::Get.new("/..%5c..")
        http.request(req){|res| assert_equal("301", res.code, log.call) }
      end
    end
  end

  def test_short_filename
    return if File.executable?(__FILE__) # skip on strange file system

    log_tester = lambda {|log, access_log|
      log = log.reject {|s| /ERROR '.*' not found\./ =~ s }
      log = log.reject {|s| /WARN  the request refers nondisclosure name/ =~ s }
      assert_equal([], log)
    }
    TestWEBrick.start_cgi_server({}, log_tester) do |server, addr, port, log|
      http = Net::HTTP.new(addr, port)
      if windows?
        root = File.dirname(__FILE__).tr("/", "\\")
        fname = IO.popen(%W[dir /x #{root}\\webrick_long_filename.cgi], encoding: "binary", &:read)
        fname.sub!(/\A.*$^$.*$^$/m, '')
        if fname
          fname = fname[/\s(w.+?cgi)\s/i, 1]
          fname.downcase!
        end
      else
        fname = "webric~1.cgi"
      end
      req = Net::HTTP::Get.new("/#{fname}/test")
      http.request(req) do |res|
        if windows?
          assert_equal("200", res.code, log.call)
          assert_equal("/test", res.body, log.call)
        else
          assert_equal("404", res.code, log.call)
        end
      end

      req = Net::HTTP::Get.new("/.htaccess")
      http.request(req) {|res| assert_equal("404", res.code, log.call) }
      req = Net::HTTP::Get.new("/htacce~1")
      http.request(req) {|res| assert_equal("404", res.code, log.call) }
      req = Net::HTTP::Get.new("/HTACCE~1")
      http.request(req) {|res| assert_equal("404", res.code, log.call) }
    end
  end

  def test_multibyte_char_in_path
    if Encoding.default_external == Encoding.find('US-ASCII')
      reset_encoding = true
      verb = $VERBOSE
      $VERBOSE = false
      Encoding.default_external = Encoding.find('UTF-8')
    end

    c = "\u00a7"
    begin
      c = c.encode('filesystem')
    rescue EncodingError
      c = c.b
    end
    Dir.mktmpdir(c) do |dir|
      basename = "#{c}.txt"
      File.write("#{dir}/#{basename}", "test_multibyte_char_in_path")
      Dir.mkdir("#{dir}/#{c}")
      File.write("#{dir}/#{c}/#{basename}", "nested")
      config = {
        :DocumentRoot => dir,
        :DirectoryIndex => [basename],
      }
      TestWEBrick.start_httpserver(config) do |server, addr, port, log|
        http = Net::HTTP.new(addr, port)
        path = "/#{basename}"
        req = Net::HTTP::Get.new(WEBrick::HTTPUtils::escape(path))
        http.request(req){|res| assert_equal("200", res.code, log.call + "\nFilesystem encoding is #{Encoding.find('filesystem')}") }
        path = "/#{c}/#{basename}"
        req = Net::HTTP::Get.new(WEBrick::HTTPUtils::escape(path))
        http.request(req){|res| assert_equal("200", res.code, log.call) }
        req = Net::HTTP::Get.new('/')
        http.request(req){|res|
          assert_equal("test_multibyte_char_in_path", res.body, log.call)
        }
      end
    end
  ensure
    if reset_encoding
      Encoding.default_external = Encoding.find('US-ASCII')
      $VERBOSE = verb
    end
  end

  def test_script_disclosure
    return if File.executable?(__FILE__) # skip on strange file system

    config = {
      :CGIInterpreter => TestWEBrick::RubyBinArray,
      :DocumentRoot => File.dirname(__FILE__),
      :CGIPathEnv => ENV['PATH'],
      :RequestCallback => Proc.new{|req, res|
        def req.meta_vars
          meta = super
          meta["RUBYLIB"] = $:.join(File::PATH_SEPARATOR)
          meta[RbConfig::CONFIG['LIBPATHENV']] = ENV[RbConfig::CONFIG['LIBPATHENV']] if RbConfig::CONFIG['LIBPATHENV']
          return meta
        end
      },
    }
    log_tester = lambda {|log, access_log|
      log = log.reject {|s| /ERROR '.*' not found\./ =~ s }
      assert_equal([], log)
    }
    TestWEBrick.start_httpserver(config, log_tester) do |server, addr, port, log|
      http = Net::HTTP.new(addr, port)
      http.read_timeout = EnvUtil.apply_timeout_scale(60)
      http.write_timeout = EnvUtil.apply_timeout_scale(60) if http.respond_to?(:write_timeout=)

      req = Net::HTTP::Get.new("/webrick.cgi/test")
      http.request(req) do |res|
        assert_equal("200", res.code, log.call)
        assert_equal("/test", res.body, log.call)
      end

      resok = windows?
      response_assertion = Proc.new do |res|
        if resok
          assert_equal("200", res.code, log.call)
          assert_equal("/test", res.body, log.call)
        else
          assert_equal("404", res.code, log.call)
        end
      end
      req = Net::HTTP::Get.new("/webrick.cgi%20/test")
      http.request(req, &response_assertion)
      req = Net::HTTP::Get.new("/webrick.cgi./test")
      http.request(req, &response_assertion)
      resok &&= File.exist?(__FILE__+"::$DATA")
      req = Net::HTTP::Get.new("/webrick.cgi::$DATA/test")
      http.request(req, &response_assertion)
    end
  end

  def test_erbhandler
    config = { :DocumentRoot => File.dirname(__FILE__) }
    log_tester = lambda {|log, access_log|
      log = log.reject {|s| /ERROR '.*' not found\./ =~ s }
      assert_equal([], log)
    }
    TestWEBrick.start_httpserver(config, log_tester) do |server, addr, port, log|
      http = Net::HTTP.new(addr, port)
      req = Net::HTTP::Get.new("/webrick.rhtml")
      http.request(req) do |res|
        assert_equal("200", res.code, log.call)
        assert_match %r!\Areq to http://[^/]+/webrick\.rhtml {}\n!, res.body
      end
    end
  end
end
