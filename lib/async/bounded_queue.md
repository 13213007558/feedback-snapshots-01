A fiber-aware, capacity limited queue. It behaves like a bounded queue for producers, but also supports *reservation*, which lets a consumer hold the front item while performing asynchronous validation without freeing capacity.

The reserved item stays in the queue until the consumer reaches a decision:

- `commit` accepts the item, removes it and frees capacity.
- `reject` refuses the item, removes it and returns a terminal `Async::BoundedQueue::Rejection` receipt.

If the consumer task is stopped while validation is still pending, the item is never committed or rejected, so it remains at its original position and another consumer can take it over.

## Example

~~~ ruby
require 'async'
require 'async/bounded_queue'
require 'async/consumer'

Sync do
	# Only one item may count toward capacity at a time:
	queue = Async::BoundedQueue.new(1)
	
	queue << :job_v1
	
	# The validator decides whether this consumer can handle the item's version:
	validator = lambda do |item|
		item == :job_v2
	end
	
	handled = []
	consumer = Async::Consumer.new(queue, validator: validator) do |item|
		handled << item
	end
	
	# :job_v1 is refused and removed, producing a recognizable terminal receipt:
	rejection = consumer.consume
	rejection.class # => Async::BoundedQueue::Rejection
	rejection.rejected? # => true
	rejection.item # => :job_v1
	
	# A new item can now enter the freed slot and is accepted and handled:
	queue << :job_v2
	consumer.consume
	handled # => [:job_v2]
end
~~~
