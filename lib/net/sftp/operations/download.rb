require 'pathname'
require 'tempfile'
require 'net/ssh/loggable'

module Net; module SFTP; module Operations

  # A general purpose downloader module for Net::SFTP. It can download files
  # into IO objects, or directly to files on the local file system. It can
  # even download entire directory trees via SFTP, and provides a flexible
  # progress reporting mechanism.
  #
  # To download a single file from the remote server, simply specify both the
  # remote and local paths:
  #
  #   downloader = sftp.download("/path/to/remote.txt", "/path/to/local.txt")
  #
  # By default, this operates asynchronously, so if you want to block until
  # the download finishes, you can use the 'bang' variant:
  #
  #   sftp.download!("/path/to/remote.txt", "/path/to/local.txt")
  #
  # Or, if you have multiple downloads that you want to run in parallel, you can
  # employ the #wait method of the returned object:
  #
  #   dls = %w(file1 file2 file3).map { |f| sftp.download("remote/#{f}", f) }
  #   dls.each { |d| d.wait }
  #
  # To download an entire directory tree, recursively, simply specify :recursive => true:
  #
  #   sftp.download!("/path/to/remotedir", "/path/to/local", :recursive => true)
  #
  # This will download "/path/to/remotedir", its contents, its subdirectories,
  # and their contents, recursively, to "/path/to/local" on the local host.
  # (If you specify :recursive => true and the source is not a directory,
  # you'll get an error!)
  #
  # If you want to pull the contents of a file on the remote server, and store
  # the data in memory rather than immediately to disk, you can pass an IO
  # object as the destination:
  #
  #   require 'stringio'
  #   io = StringIO.new
  #   sftp.download!("/path/to/remote", io)
  #
  # This will only work for single-file downloads. Trying to do so with
  # :recursive => true will cause an error.
  #
  # The following options are supported:
  #
  # * <tt>:progress</tt> - either a block or an object to act as a progress
  #   callback. See the discussion of "progress monitoring" below.
  # * <tt>:requests</tt> - the number of pending SFTP requests to allow at
  #   any given time. When downloading a single file, this is the number of
  #   reads kept in flight and defaults to 64. When downloading an entire
  #   directory tree recursively, it is the number of files and directories
  #   transferred at once and defaults to 16. Setting this higher might
  #   improve throughput, particularly on high-latency links. Reducing it
  #   will reduce throughput.
  # * <tt>:read_size</tt> - the maximum number of bytes to read at a time
  #   from the source. Increasing this value might improve throughput. It
  #   defaults to 32,000 bytes.
  # * <tt>:preserve</tt> - if true, the local files and directories get the
  #   access and modification times of the remote ones, and their permissions
  #   are set exactly, even on files that already exist and regardless of the
  #   umask.
  #
  # Like OpenSSH's sftp client, new local files and directories are created
  # with the permissions of the remote ones, without setuid, setgid and sticky
  # bits and subject to the umask. Nothing is set when +local+ is an IO object.
  # If the remote attributes can't be read, the download goes ahead with
  # default permissions; if they can't be applied locally, a warning is logged
  # and the download still succeeds.
  #
  # A single file downloaded to a local path is written to a temporary file in
  # the destination's directory. It replaces the destination, atomically and
  # preserving an existing destination's permissions, only after every read
  # and the server's acknowledgement of the remote close have succeeded. If a
  # read or the close fails, or #abort! is called, the temporary file is
  # removed and the existing destination is left as it was: its contents,
  # times and permissions are not changed. (A symlink given as +local+ is
  # followed, so the file it points at is replaced and the symlink remains.)
  # An IO object given as +local+ is written directly, flushed and left open,
  # as before.
  #
  # == Progress Monitoring
  #
  # Sometimes it is desirable to track the progress of a download. There are
  # two ways to do this: either using a callback block, or a special custom
  # object.
  #
  # Using a block it's pretty straightforward:
  #
  #   sftp.download!("remote", "local") do |event, downloader, *args|
  #     case event
  #     when :open then
  #       # args[0] : file metadata
  #       puts "starting download: #{args[0].remote} -> #{args[0].local} (#{args[0].size} bytes}"
  #     when :get then
  #       # args[0] : file metadata
  #       # args[1] : byte offset in remote file
  #       # args[2] : data that was received
  #       puts "writing #{args[2].length} bytes to #{args[0].local} starting at #{args[1]}"
  #     when :close then
  #       # args[0] : file metadata
  #       puts "finished with #{args[0].remote}"
  #     when :mkdir then
  #       # args[0] : local path name
  #       puts "creating directory #{args[0]}"
  #     when :finish then
  #       puts "all done!"
  #     end
  #   end
  #
  # However, for more complex implementations (e.g., GUI interfaces and such)
  # a block can become cumbersome. In those cases, you can create custom
  # handler objects that respond to certain methods, and then pass your handler
  # to the downloader:
  #
  #   class CustomHandler
  #     def on_open(downloader, file)
  #       puts "starting download: #{file.remote} -> #{file.local} (#{file.size} bytes)"
  #     end
  #
  #     def on_get(downloader, file, offset, data)
  #       puts "writing #{data.length} bytes to #{file.local} starting at #{offset}"
  #     end
  #
  #     def on_close(downloader, file)
  #       puts "finished with #{file.remote}"
  #     end
  #
  #     def on_mkdir(downloader, path)
  #       puts "creating directory #{path}"
  #     end
  #
  #     def on_finish(downloader)
  #       puts "all done!"
  #     end
  #   end
  #
  #   sftp.download!("remote", "local", :progress => CustomHandler.new)
  #
  # If you omit any of those methods, the progress updates for those missing
  # events will be ignored. You can create a catchall method named "call" for
  # those, instead.
  class Download
    include Net::SSH::Loggable

    # The destination of the download (the name of a file or directory on
    # the local server, or an IO object)
    attr_reader :local

    # The source of the download (the name of a file or directory on the
    # remote server)
    attr_reader :remote

    # The hash of options that was given to this Download instance.
    attr_reader :options

    # The SFTP session instance that drives this download.
    attr_reader :sftp

    # The properties hash for this object
    attr_reader :properties

    # Instantiates a new downloader process on top of the given SFTP session.
    # +local+ is either an IO object that should receive the data, or a string
    # identifying the target file or directory on the local host. +remote+ is
    # a string identifying the location on the remote host that the download
    # should source.
    #
    # This will return immediately, and requires that the SSH event loop be
    # run in order to effect the download. (See #wait.)
    def initialize(sftp, local, remote, options={}, &progress)
      local = local.to_path if local.is_a?(Pathname)
      remote = remote.to_path if remote.is_a?(Pathname)

      @sftp = sftp
      @local = local
      @remote = remote
      @progress = progress || options[:progress]
      @options = options
      @active = 0
      @aborted = false
      @directories = []
      @temps = []
      @properties = options[:properties] || {}
      requests
      read_size

      self.logger = sftp.logger

      if recursive? && local.respond_to?(:write)
        raise ArgumentError, "cannot download a directory tree in-memory"
      end

      @temporary = !local.respond_to?(:write) && !recursive?
      @stack = [Entry.new(remote, local, recursive?)]
      process_next_entry
    end

    # Returns the value of the :recursive key in the options hash that was
    # given when the object was instantiated.
    def recursive?
      options[:recursive]
    end

    # Returns true if there are any active requests or pending files or
    # directories.
    def active?
      @active > 0 || stack.any?
    end

    # Forces the transfer to stop. Reads already sent are left to finish,
    # then each open file is closed, so #wait returns once that is done.
    def abort!
      @aborted = true
      @stack.clear
    end

    # Runs the SSH event loop for as long as the downloader is active (see
    # #active?). This can be used to block until the download completes.
    def wait
      sftp.loop { active? }
      self
    ensure
      discard_temp_files
    end

    # Returns the property with the given name. This allows Download instances
    # to store their own state when used as part of a state machine.
    def [](name)
      @properties[name.to_sym]
    end

    # Sets the given property to the given name. This allows Download instances
    # to store their own state when used as part of a state machine.
    def []=(name, value)
      @properties[name.to_sym] = value
    end

    private

      # A simple struct for encapsulating information about a single remote
      # file or directory that needs to be downloaded.
      Entry = Struct.new(:remote, :local, :directory, :size, :handle, :offset, :sink,
                         :next_read, :pending, :window, :chunks, :eof, :attributes, :error,
                         :temp, :target, :mode)

      #--
      # "ruby -w" hates private attributes, so we have to do these longhand
      #++

      # The stack of Entry instances, indicating which files and directories
      # on the remote host remain to be downloaded.
      def stack; @stack; end

      # The progress handler for this instance. Possibly nil.
      def progress; @progress; end

      # The default read size.
      DEFAULT_READ_SIZE = 32_768

      # The number of bytes to read at a time from remote files.
      def read_size
        @read_size ||= positive_option(:read_size, DEFAULT_READ_SIZE)
      end

      # The number of simultaneous SFTP requests to use to effect the download.
      # Defaults to 16 for recursive downloads and 64 for single files.
      def requests
        @requests ||= positive_option(:requests, recursive? ? 16 : 64)
      end

      # The most reads a single file may have outstanding at once.
      def read_window_limit
        recursive? ? 1 : requests
      end

      def preserve?
        options[:preserve]
      end

      def positive_option(name, default)
        value = (options[name] || default).to_i
        raise ArgumentError, ":#{name} must be positive" unless value > 0

        value
      end

      # Enqueues as many files and directories from the stack as possible
      # (see #requests).
      def process_next_entry
        while stack.any? && requests > @active
          entry = stack.shift
          @active += 1

          if entry.directory
            update_progress(:mkdir, entry.local)
            refuse_symlink!(entry.local) if server_named?(entry) && ::File.symlink?(entry.local)
            created = !::File.directory?(entry.local)
            ::Dir.mkdir(entry.local, local_permissions(entry, 0777) | 0300) if created
            if created || preserve?
              @directories << entry
              stat_directory(entry) unless entry.attributes
            end
            request = sftp.opendir(entry.remote, &method(:on_opendir))
            request[:entry] = entry
          else
            open_file(entry)
          end
        end

        if !active?
          set_directory_attributes
          update_progress(:finish)
        end
      end

      # Only entries listed by readdir come with attributes.
      def stat_directory(entry)
        @active += 1
        sftp.stat(entry.remote) do |response|
          @active -= 1
          entry.attributes = remote_attributes(response, "stat #{entry.remote}")
          process_next_entry
        end
      end

      # Without the remote attributes the download goes ahead with default
      # permissions and no times, as it would for a server that never sent any.
      def remote_attributes(response, operation)
        return response[:attrs] if response.ok?

        debug { "#{operation} failed, using default attributes: #{response}" }
        nil
      end

      # Deepest directories first, after their contents; setting attributes on
      # a directory doesn't change its parent's modification time.
      def set_directory_attributes
        @directories.reverse_each do |entry|
          next unless entry.attributes

          permissions = local_permissions(entry, 0777)
          permissions &= ~::File.umask unless preserve?
          set_local_attributes(entry, permissions)
        end
        @directories.clear
      end

      # setuid, setgid and sticky bits are never applied, matching OpenSSH.
      def local_permissions(entry, default)
        permissions = entry.attributes && entry.attributes.permissions
        permissions ? permissions & 0777 : default
      end

      # Like OpenSSH's sftp client, failing to set attributes only warns; the
      # data has already been transferred.
      def set_local_attributes(entry, permissions)
        attempt_local("chmod", entry) { ::File.chmod(permissions, entry.local) } if permissions

        attributes = entry.attributes
        return unless preserve? && attributes && attributes.atime && attributes.mtime
        attempt_local("utime", entry) { ::File.utime(attributes.atime, attributes.mtime, entry.local) }
      end

      def attempt_local(operation, entry)
        yield
      rescue SystemCallError => e
        lwarn { "#{operation} #{entry.temp ? entry.target : entry.local} failed: #{e.message}" }
      end

      # Called when a remote directory is "opened" for reading, e.g. to
      # enumerate its contents. Starts an readdir operation if the opendir
      # operation was successful.
      def on_opendir(response)
        entry = response.request[:entry]
        raise  StatusException.new(response, "opendir #{entry.remote}") unless response.ok?
        entry.handle = response[:handle]
        request = sftp.readdir(response[:handle], &method(:on_readdir))
        request[:parent] = entry
      end

      # Called when the next batch of items is read from a directory on the
      # remote server. If any items were read, they are added to the queue
      # and #process_next_entry is called.
      def on_readdir(response)
        entry = response.request[:parent]
        if response.eof? || @aborted
          request = sftp.close(entry.handle, &method(:on_closedir))
          request[:parent] = entry
        elsif !response.ok?
          raise StatusException.new(response, "readdir #{entry.remote}")
        else
          response[:names].each do |item|
            next if item.name == "." || item.name == ".."
            validate_entry_name!(entry, item.name)
            child = Entry.new(::File.join(entry.remote, item.name), ::File.join(entry.local, item.name), item.directory?, item.attributes.size)
            child.attributes = item.attributes
            stack << child
          end

          # take this opportunity to enqueue more requests
          process_next_entry

          request = sftp.readdir(entry.handle, &method(:on_readdir))
          request[:parent] = entry
        end
      end

      # The name comes from the server, so anything but a single path component
      # would let a malicious server write outside the target directory.
      def validate_entry_name!(entry, name)
        if name.empty? || name.include?("/") || name.include?("\0") ||
           (::File::ALT_SEPARATOR && name.include?(::File::ALT_SEPARATOR))
          raise Net::SFTP::Exception, "readdir #{entry.remote} returned an invalid file name: #{name.inspect}"
        end
      end

      # The caller's own +local+ may be a symlink on purpose; anything below it
      # was named by the server (net-sftp#162).
      def server_named?(entry)
        entry.local != local
      end

      # Like OpenSSH, the file is always created writable by its owner.
      def open_local_file(entry)
        permissions = local_permissions(entry, 0666) | 0200
        return ::File.open(entry.local, "wb", permissions) unless server_named?(entry) && defined?(::File::NOFOLLOW)

        begin
          ::File.open(entry.local, "wb", permissions, :flags => ::File::NOFOLLOW)
        rescue SystemCallError
          raise unless ::File.symlink?(entry.local)
          refuse_symlink!(entry.local)
        end
      end

      def refuse_symlink!(path)
        raise Net::SFTP::Exception, "#{path} is a symlink, refusing to follow it"
      end

      # Called when a file is to be opened for reading from the remote server.
      def open_file(entry)
        update_progress(:open, entry)
        request = sftp.open(entry.remote, &method(:on_open))
        request[:entry] = entry
      end

      # Called when a directory handle is closed.
      def on_closedir(response)
        @active -= 1
        entry = response.request[:parent]
        raise StatusException.new(response, "close #{entry.remote}") unless response.ok?
        process_next_entry
      end

      # Called when a file has been opened. This will call #request_reads
      # to initiate the data transfer.
      def on_open(response)
        entry = response.request[:entry]
        raise StatusException.new(response, "open #{entry.remote}") unless response.ok?

        entry.handle = response[:handle]
        if @aborted || entry.attributes || entry.local.respond_to?(:write)
          start_download(entry)
        else
          request = sftp.fstat(entry.handle, &method(:on_fstat))
          request[:entry] = entry
        end
      end

      # Called when the attributes of a file opened by #open_file arrive.
      def on_fstat(response)
        entry = response.request[:entry]
        entry.attributes = remote_attributes(response, "fstat #{entry.remote}")
        start_download(entry)
      end

      def start_download(entry)
        return close_aborted_file(entry) if @aborted

        prepare_temp(entry) if @temporary
        entry.sink = if entry.local.respond_to?(:write)
          entry.local
        elsif entry.target
          open_temp_file(entry)
        else
          open_local_file(entry)
        end
        entry.offset = 0
        entry.next_read = 0
        entry.pending = 0
        entry.window = 1
        entry.chunks = {}

        request_reads(entry)
      end

      # Single-file downloads to a local path are written to a temporary file
      # next to the destination. Whatever the download does to it, the
      # destination keeps its contents, times and permissions until the
      # transfer is complete. The caller's own +local+ may be a symlink, so
      # the ordinary file it resolves to is the one that gets replaced.
      def prepare_temp(entry)
        entry.target = ::File.expand_path(entry.local)
        begin
          stat = ::File.lstat(entry.target)
          if stat.symlink?
            begin
              entry.target = ::File.realpath(entry.target)
              stat = ::File.stat(entry.target)
            rescue Errno::ENOENT
              entry.target = ::File.expand_path(::File.readlink(entry.target), ::File.dirname(entry.target))
            end
          end
          entry.mode = stat.mode & 07777
        rescue Errno::ENOENT
          # The destination does not exist yet, so it gets the remote's mode.
        end
      end

      def open_temp_file(entry)
        entry.temp = ::Tempfile.create([".#{::File.basename(entry.target)}.", ".tmp"],
                                       ::File.dirname(entry.target))
        @temps << entry.temp
        entry.temp
      end

      # Only a complete transfer replaces the destination; until then the
      # temporary file is not published, so readers of the old copy see no
      # change.
      def publish_temp(entry)
        ::File.rename(entry.temp.path, entry.target)
        entry.temp.close unless entry.temp.closed?
        @temps.delete(entry.temp)
      end

      def discard_temp(entry)
        return unless entry.temp

        entry.sink.close if entry.sink && !entry.sink.closed? && !entry.sink.equal?(local)
        discard_temp_by(entry.temp)
        entry.temp = nil
      end

      def discard_temp_files
        @temps.dup.each { |temp| discard_temp_by(temp) }
      end

      def discard_temp_by(temp)
        temp.close unless temp.closed?
        ::File.unlink(temp.path) rescue nil
        @temps.delete(temp)
      end

      # Keeps up to entry.window reads of #read_size bytes outstanding until
      # the server reports EOF. The window starts at one and grows with each
      # data reply, so small files don't cost a burst of reads past their end.
      def request_reads(entry)
        while !entry.eof && !@aborted && entry.pending < entry.window
          read_range(entry, entry.next_read, read_size)
          entry.next_read += read_size
        end
      end

      def read_range(entry, offset, length)
        entry.pending += 1
        request = sftp.read(entry.handle, offset, length, &method(:on_read))
        request[:entry] = entry
        request[:offset] = offset
        request[:length] = length
      end

      # Called when a read from a file finishes. Replies can arrive out of
      # order, so data is buffered until everything before it has been
      # written. Once the server has reported EOF or a read has failed, and
      # no reads are left outstanding, the file is closed.
      def on_read(response)
        entry = response.request[:entry]
        entry.pending -= 1

        if entry.error
          # The rest of the file is no longer wanted.
        elsif response.eof?
          entry.eof = true
        elsif !response.ok?
          entry.error = StatusException.new(response, "read #{entry.remote}")
        elsif response[:data].empty? || response[:data].bytesize > response.request[:length]
          entry.error = Net::SFTP::Exception.new("read #{entry.remote} returned #{response[:data].bytesize} bytes for a #{response.request[:length]} byte request")
        else
          offset = response.request[:offset]
          length = response.request[:length]
          data = response[:data]

          # Servers may return less than asked for without being at EOF, and
          # the reads after this one have already been sent.
          read_range(entry, offset + data.bytesize, length - data.bytesize) if data.bytesize < length && !@aborted

          entry.chunks[offset] = data
          write_buffered_chunks(entry)
          entry.window += 1 if entry.window < read_window_limit
        end

        if entry.error
          close_failed_file(entry) if entry.pending.zero?
        else
          request_reads(entry)
          close_file(entry) if entry.pending.zero?
        end
      end

      # A local write error leaves a gap in the file, just like a gap in the
      # replies: the download fails rather than publishing a partial file.
      def write_buffered_chunks(entry)
        while (data = entry.chunks.delete(entry.offset))
          begin
            update_progress(:get, entry, entry.offset, data)
            entry.sink.write(data)
          rescue SystemCallError, IOError => e
            entry.error = e
            entry.chunks.clear
            return
          end
          entry.offset += data.bytesize
        end
      end

      def close_file(entry)
        return close_aborted_file(entry) if @aborted

        if entry.chunks.any?
          raise Net::SFTP::Exception, "read #{entry.remote} hit EOF at #{entry.offset} but the server returned data beyond it"
        end

        update_progress(:close, entry)
        if entry.sink.equal?(local)
          # The caller's IO stays open, but is flushed so its data is written when download! returns.
          entry.sink.flush if entry.sink.respond_to?(:flush)
        else
          entry.sink.close
        end
        set_local_attributes(entry, preserve? ? local_permissions(entry, nil) : nil) unless entry.temp || entry.local.respond_to?(:write)

        request = sftp.close(entry.handle, &method(:on_close))
        request[:entry] = entry
      end

      # Attributes are set on the temporary file, so the destination keeps
      # its own until the complete file replaces it. An existing destination
      # keeps its permissions, so the remote's mode only applies to new files.
      def set_temp_attributes(entry)
        permissions = temp_permissions(entry)
        begin
          ::File.chmod(permissions, entry.temp.path) if permissions
        rescue SystemCallError => e
          lwarn { "chmod #{entry.target} failed: #{e.message}" }
        end

        return unless preserve?
        attributes = entry.attributes
        return unless attributes && attributes.atime && attributes.mtime
        begin
          ::File.utime(attributes.atime, attributes.mtime, entry.temp.path)
        rescue SystemCallError => e
          lwarn { "utime #{entry.target} failed: #{e.message}" }
        end
      end

      def temp_permissions(entry)
        permissions = entry.attributes && entry.attributes.permissions
        if preserve? && permissions
          permissions & 0777
        elsif entry.mode
          entry.mode
        elsif permissions
          permissions & 0777 & ~::File.umask
        else
          0666 & ~::File.umask
        end
      end

      # The local file is left untouched: it may hold an earlier copy.
      def close_aborted_file(entry)
        discard_temp(entry)
        update_progress(:close, entry)
        request = sftp.close(entry.handle, &method(:on_close))
        request[:entry] = entry
      end

      # Called when a file handle is closed. The data only counts as
      # delivered once the server acknowledges the close, so a failed close
      # discards the temporary file as well as a failed read.
      def on_close(response)
        @active -= 1
        entry = response.request[:entry]
        if entry.error
          discard_temp(entry)
          raise entry.error
        end
        unless response.ok?
          discard_temp(entry)
          raise StatusException.new(response, "close #{entry.remote}")
        end
        if @aborted
          discard_temp(entry)
        elsif entry.temp
          set_temp_attributes(entry)
          publish_temp(entry)
        elsif !entry.local.respond_to?(:write)
          set_local_attributes(entry, preserve? ? local_permissions(entry, nil) : nil)
        end
        process_next_entry
      end

      # Waiting for every reply before raising keeps the remote handle from
      # leaking and the error from being raised again by each later reply.
      def close_failed_file(entry)
        entry.sink.close unless entry.sink.equal?(local)
        discard_temp(entry)
        request = sftp.close(entry.handle, &method(:on_close))
        request[:entry] = entry
      end

      # If a progress callback or object has been set, this will report
      # the progress to that callback or object.
      def update_progress(hook, *args)
        on = "on_#{hook}"
        if progress.respond_to?(on)
          progress.send(on, self, *args)
        elsif progress.respond_to?(:call)
          progress.call(hook, self, *args)
        end
      end
  end

end; end; end
