require 'puma'; require 'puma/configuration'; require 'puma/app/status'
c=Puma::Configuration.new; raise 'bad baseline' unless c.respond_to?(:options) && Puma::App::Status
puts "baseline OK"
