require 'sidekiq'; require 'sidekiq/processor'; c=Sidekiq::Config.new; raise 'bad baseline' unless c.default_capsule && Sidekiq::Processor
puts "baseline OK"
