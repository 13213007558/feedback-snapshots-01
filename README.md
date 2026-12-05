# Net::POP3

This library provides functionality for retrieving
email via POP3, the Post Office Protocol version 3. For details
of POP3, see [RFC1939](http://www.ietf.org/rfc/rfc1939.txt).

## Installation

Add this line to your application's Gemfile:

```ruby
gem 'net-pop'
```

And then execute:

    $ bundle

Or install it yourself as:

    $ gem install net-pop

## Usage

This example retrieves messages from the server and deletes them
on the server.

Messages are written to files named 'inbox/1', 'inbox/2', ....
Replace 'pop.example.com' with your POP3 server address, and
'YourAccount' and 'YourPassword' with the appropriate account
details.

```ruby
require 'net/pop'

pop = Net::POP3.new('pop.example.com')
pop.start('YourAccount', 'YourPassword')             # (1)
if pop.mails.empty?
  puts 'No mail.'
else
  i = 0
  pop.each_mail do |m|   # or "pop.mails.each ..."   # (2)
    File.open("inbox/#{i}", 'w') do |f|
      f.write m.pop
    end
    m.delete
    i += 1
  end
  puts "#{pop.mails.size} mails popped."
end
pop.finish                                           # (3)
```

1. Call Net::POP3#start and start POP session.
2. Access messages by using POP3#each_mail and/or POP3#mails.
3. Close POP session by calling POP3#finish or use the block form of #start.

### Deleting approved mail by UIDL

A POP3 sequence number is only valid for the session that produced it.
If a maintenance step lists candidates now and cleanup runs later in
another session, approve the stable UID (`POPMail#unique_id`) rather
than the message object:

```ruby
approved = pop.mails.first(2).map(&:unique_id)

result = Net::POP3.delete_by_uidl('pop.example.com', 110,
                                  'YourAccount', 'YourPassword',
                                  approved)
case result.committed
when true  then puts "deleted #{result.marked.size} approved mail(s)"
when false then puts "not committed; missing UIDs need a new approval: #{result.missing_uids}"
when nil   then puts "QUIT reply was lost; do not retry blindly"
end
```

`delete_by_uidl` opens its own session, maps each approved UID to the
sequence number current in that session, and treats the approved set as
one group. If a later `DELE` is refused while the connection is still
usable, the group's earlier marks are withdrawn with `RSET` before the
session ends; if `RSET` itself cannot be confirmed, `QUIT` is not sent so
the partly-marked group is not committed. `POPMail#delete` and the
existing session-based delete interface are unchanged.

## Development

After checking out the repo, run `bin/setup` to install dependencies. Then, run `rake test` to run the tests. You can also run `bin/console` for an interactive prompt that will allow you to experiment.

To install this gem onto your local machine, run `bundle exec rake install`. To release a new version, update the version number in `version.rb`, and then run `bundle exec rake release`, which will create a git tag for the version, push git commits and tags, and push the `.gem` file to [rubygems.org](https://rubygems.org).

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/ruby/net-pop.
