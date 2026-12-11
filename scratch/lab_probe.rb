require "active_record"
require "pg"
puts "RUBY #{RUBY_VERSION} engine=#{RUBY_ENGINE}"
puts "LAB_PEER=#{ENV['LAB_PEER']} peers=#{ENV['LAB_PEERS']} old=#{ENV['LAB_OLD_HOST']}:#{ENV['LAB_OLD_PORT']} new=#{ENV['LAB_NEW_HOST']}:#{ENV['LAB_NEW_PORT']}"
[["old", ENV["LAB_OLD_HOST"]], ["new", ENV["LAB_NEW_HOST"]]].each do |side, host|
  begin
    ActiveRecord::Base.establish_connection(adapter: "postgresql", host: host, port: ENV.fetch("LAB_OLD_PORT", "5432"),
      database: ENV.fetch("LAB_DB", "lab"), username: ENV.fetch("LAB_USER", "lab"), password: ENV.fetch("LAB_PASSWORD", "lab"),
      prepared_statements: false, connect_timeout: 5)
    v = ActiveRecord::Base.connection.select_value("SELECT version()")
    puts "#{side} PG OK: #{v.split.first(2).join(' ')}"
  rescue => e
    puts "#{side} PG FAIL: #{e.class}: #{e.message[0,200]}"
  end
end
ActiveRecord::Base.establish_connection(adapter: "postgresql", host: ENV["LAB_OLD_HOST"], database: "lab",
  username: "lab", password: "lab", prepared_statements: false)
begin
  require "rails"
  require "active_job"
  require "good_job"
  puts "GOODJOB LOAD OK #{GoodJob::VERSION}"
  puts "Rule methods: #{GoodJob::ActiveJobExtensions::Concurrency::Rule.instance_methods(false).sort.inspect}"
rescue => e
  puts "GOODJOB LOAD FAIL: #{e.class}: #{e.message[0,500]}"
  puts e.backtrace.first(8).join("\n")
end
