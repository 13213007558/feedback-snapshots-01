# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async/container/exit"

describe Async::Container::Exit do
	let(:child) {Object.new}
	
	def status(success: true, termsig: nil, exitstatus: nil)
		Struct.new(:success?, :termsig, :exitstatus).new(success, termsig, exitstatus)
	end
	
	with "#observed?" do
		it "is observed when a status was recorded" do
			record = subject.new(child, status, name: "worker")
			
			expect(record).to be(:observed?)
		end
		
		it "is not observed when the waiter left first" do
			record = subject.new(child, nil, name: "worker")
			
			expect(record).not.to be(:observed?)
		end
	end
	
	with "#finished?" do
		it "is finished for a record written after the run" do
			record = subject.new(child, status, name: "worker")
			
			expect(record).to be(:finished?)
		end
		
		it "is not finished for a record written at registration" do
			record = subject.new(child, nil, name: "worker", finished: false)
			
			expect(record).not.to be(:finished?)
		end
	end
	
	with "#outcome" do
		it "is success when the status succeeded" do
			record = subject.new(child, status(success: true), name: "worker")
			
			expect(record.outcome).to be == :success
		end
		
		it "is failure when the status failed" do
			record = subject.new(child, status(success: false, termsig: 9), name: "worker")
			
			expect(record.outcome).to be == :failure
		end
		
		it "is unknown when no status was observed" do
			record = subject.new(child, nil, name: "worker")
			
			expect(record.outcome).to be == :unknown
		end
	end
	
	with "#cleanup" do
		it "is child_exit when the child finished on its own" do
			record = subject.new(child, status, name: "worker", stopping: false)
			
			expect(record.cleanup).to be == :child_exit
		end
		
		it "is container_stop when the container was stopping" do
			record = subject.new(child, status, name: "worker", stopping: true)
			
			expect(record.cleanup).to be == :container_stop
		end
		
		it "is waiter_exited when the waiter left before the child" do
			record = subject.new(child, nil, name: "worker", stopping: true)
			
			expect(record.cleanup).to be == :waiter_exited
		end
	end
	
	with "#finish" do
		it "completes an in-flight record in place" do
			record = subject.new(child, nil, name: "worker", finished: false)
			
			record.finish(status(success: true), stopping: true)
			
			expect(record).to be(:finished?)
			expect(record.cleanup).to be == :container_stop
			expect(record.outcome).to be == :success
		end
	end
	
	with "#reconcile" do
		it "completes an unknown record without changing an observed one" do
			record = subject.new(child, nil, name: "worker")
			
			record.reconcile(status(success: false, termsig: 9), by: :handover)
			
			expect(record).to be(:observed?)
			expect(record).to be(:reconciled?)
			expect(record.cleanup).to be == :handover
			expect(record.outcome).to be == :failure
		end
		
		it "does not overwrite a status the waiter already observed" do
			record = subject.new(child, status(success: true), name: "worker")
			
			record.reconcile(status(success: false), by: :handover)
			
			expect(record.outcome).to be == :success
			expect(record).to be(:reconciled?)
		end
	end
	
	with "#as_json" do
		it "uses the child's run identity and reports the outcome" do
			child = Class.new do
				def as_json
					{process_id: 1234, name: "worker"}
				end
			end.new
			
			record = subject.new(child, status(success: false, termsig: 9), name: "worker", key: :worker, sequence: 2)
			
			json = record.as_json
			
			expect(json).to have_keys(
				sequence: be == 2,
				name: be == "worker",
				key: be == :worker,
				run: be == {process_id: 1234, name: "worker"},
				outcome: be == :failure,
				cleanup: be == :child_exit,
				finished: be == true,
				observed: be == true,
				reconciled: be == false,
				stopping: be == false,
			)
		end
		
		it "reports an unknown outcome when the waiter left" do
			record = subject.new(child, nil, name: "worker", sequence: 3)
			
			json = record.as_json
			
			expect(json).to have_keys(
				sequence: be == 3,
				outcome: be == :unknown,
				cleanup: be == :waiter_exited,
				finished: be == true,
				observed: be == false,
				status: be_nil,
			)
		end
	end
end
