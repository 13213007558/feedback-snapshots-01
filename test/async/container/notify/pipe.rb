# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2020-2025, by Samuel Williams.
# Copyright, 2020, by Olle Jonsson.

require "async/container/controller"
require "async/container/controllers"

describe Async::Container::Notify::Pipe do
	let(:notify_script) {Async::Container::Controllers.path_for("notify")}
	
	it "receives notification of child status" do
		container = Async::Container.new
		
		container.spawn(restart: false) do |instance|
			instance.exec(
				"bundle", "exec",
				notify_script, ready: false
			)
		end
		
		# Wait for the state to be updated by the child process:
		container.sleep
		
		_child, state = container.state.first
		expect(state).to be == {status: "Initializing controller..."}
		
		container.wait
		
		expect(container.statistics).to have_attributes(failures: be == 0)
	end
	
	it "writes data with one write call" do
		output = StringIO.new
		expect(output).to receive(:write).with("{\"ready\":true,\"status\":\"All systems go!\"}\n")
		
		client = Async::Container::Notify::Pipe.new(output)
		client.send(ready: true, status: "All systems go!")
		
		expect(output.string).to be == "{\"ready\":true,\"status\":\"All systems go!\"}\n"
	end

	with "#before_spawn" do
		it "carries the startup identity into the child environment" do
			arguments = []
			options = {}
			
			client = subject.new(StringIO.new)
			client.before_spawn(arguments, options, identity: "run-42")
			
			expect(arguments.first).to have_keys(
				subject::NOTIFY_IDENTITY => be == "run-42",
				subject::NOTIFY_PIPE => be == "3",
			)
		end
	end
	
	with "#identity" do
		it "includes the identity in messages when set" do
			output = StringIO.new
			
			client = subject.new(output)
			client.identity = "run-42"
			client.send(ready: true)
			
			message = JSON.parse(output.string)
			
			expect(message).to have_keys(
				"ready" => be == true,
				"identity" => be == "run-42",
			)
		end
		
		it "does not change messages when no identity is set" do
			output = StringIO.new
			
			client = subject.new(output)
			client.send(hello: "world")
			
			message = JSON.parse(output.string)
			
			expect(message).to be == {"hello" => "world"}
		end
	end
	
end
